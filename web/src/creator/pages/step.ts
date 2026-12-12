// A creator step page, `/app/programmes/{p}/creator/{step}` for steps 1
// to 10 (R-PG-01, TH-49; M4 design sections 2.2 J1 and 3.2).
//
// - Each field of the step is one `[data-field]` editor, showing the
//   draft value.
// - Template narrative that is not accepted yet is shown as editable text
//   with `[data-action="accept-narrative"]`. It is never applied
//   silently: until a person accepts or edits it, the draft holds no
//   value for the field (`programme-creator.md`, Template library).
// - Narrative text the draft holds has `[data-action="edit-narrative"]`,
//   which sends `creator.edit_narrative` (Daniel, 2026-11-15).
// - `#creator-step-save` sends only the fields a person changed, as one
//   `creator.save_fields` against the current revision. The step's check
//   results then show in `#creator-step-checks`, and
//   `#creator-step-status` carries `data-state="saved"`.
// - The body is `{base, fields: [{field, value}]}`. `field` is the key of
//   `FieldId::key`, and `value` is the field's JSON value, not a string of
//   canonical text. The page sends no digest and no provenance.
// - The cell adapter (lane W3b) canonicalises `value` with
//   `fstp_json::to_canonical` and decodes it with `decode_field_value_in`.
//   It then computes the `ValueDigest` and sets `Provenance::Manual`, so a
//   client never asserts where a value came from.
// - Step 9 also holds the invitations of the People step.
// - The Planning Studio (`SPEC/12-journey-ui.md` section 8.2): the step
//   navigation groups the steps under the five studios, each step with
//   the state of the creator's report. `#creator-step-next` is a link
//   only once this step has no failure, and a step opened before an
//   earlier one validated says so. The report is read on load and after
//   each save, never computed here.
// - On an active programme, the P-01 and P-09 editors say before the save
//   that a change returns each approved call to DRAFT (R-PC-03 NOTE), and
//   the page says that a change applies from the next call (I-12).

import { h } from "../../core/dom.js";
import { inviteSection } from "../../people/invite.js";
import { clearProblems, fieldEditor, showProblems, valueFact, type FieldEditor, type Problem } from "../editor.js";
import { fieldsOf, type FieldDef } from "../fields.js";
import { frame, hush, ready, statusRegion, warn } from "../frame.js";
import { labelOr, t } from "../i18n.js";
import { CREATOR_STEPS, canonicalJson, draftValue, readReport, stepOfResult, type Draft, type Report } from "../model.js";
import { anyObject, call, report } from "../ops.js";
import { stepStates } from "../../studio/model.js";
import { afterApprovalNote, frozenNote, nextControl, notOpenNote } from "../../studio/view.js";
import { button } from "../../ui/button.js";
import { progressBar } from "../../ui/kit.js";
import { checkSummary, failed, loadDraft, loadReport, overviewLink, queue, stepTitle } from "./common.js";
import { FUNDING_PATH, type FundingDefaults, decodeFunding } from "../../shell/funding.js";

/**
 * The narrative fields, which `creator.edit_narrative` edits once the
 * draft holds them (`fstp_creator` `is_narrative`).
 */
const NARRATIVE_KEYS: readonly string[] = [
  "funder.action_acronym",
  "funder.coordinator_name",
  "funder.coordinator_contact",
  "identity.name",
  "identity.narrative",
  "identity.scope",
  "eligibility.persons_supported",
  "eligibility.minors",
  "money.amount_criteria",
  "comms.message_templates",
  "comms.faq",
  "comms.contact",
];

/** One field on the page. */
interface Shown {
  readonly key: string;
  readonly editor: FieldEditor;
  /** Whether the draft holds template narrative for it that awaits acceptance. */
  pending: boolean;
  /** Whether the editor shows an organisation default the draft does not hold yet (ADR-034). */
  suggested: boolean;
}

/**
 * ADR-034: the step 1 fields an empty draft fills from the organisation's
 * funding card defaults (`tenant.set_funding_defaults`), so a new
 * programme needs no typing. The value is saved with the step.
 */
const SUGGESTED: Readonly<Record<string, (d: FundingDefaults) => string>> = {
  "funder.coordinator_name": (d) => d.name,
  "funder.coordinator_contact": (d) => d.contact,
};

/**
 * The screens of a step, each a few related fields under one plain
 * title. A step not listed here shows its fields on one screen. A field
 * a step has but no screen names goes on a last screen, so no field is
 * ever lost from the page.
 */
const PARTS: Readonly<Record<string, readonly (readonly [string, readonly string[]])[]>> = {
  funder: [
    ["fixed", ["funder.p53_funder_profile"]],
    ["action", ["funder.action_number", "funder.action_acronym"]],
    ["coordinator", ["funder.coordinator_name", "funder.coordinator_contact"]],
    ["money", ["funder.p56_fstp_budget", "funder.p58_recipient_ceiling", "funder.p57_action_dates"]],
    ["retention", ["funder.p41_funder_retention", "funder.p22_trace_retention", "funder.p46_switch_retrieval_period", "funder.p43_licence_grace_period"]],
  ],
  identity: [
    ["about", ["identity.name", "identity.narrative", "identity.scope"]],
    ["web", ["identity.public_slug", "identity.p25_language"]],
  ],
  eligibility: [
    ["who", ["eligibility.persons_supported", "eligibility.minors"]],
    ["excluded", ["eligibility.p13_excluded_classes", "eligibility.p17_tie_break"]],
    ["verification", ["eligibility.p18_verification_methods", "eligibility.p19_document_retention", "eligibility.p45_relying_party_mode"]],
  ],
  funding: [
    ["activities", ["funding.p55_activity_types"]],
    ["licences", ["funding.p26_licences"]],
  ],
  evaluation: [
    ["criteria", ["evaluation.p09_knock_outs", "evaluation.p01_criteria", "evaluation.p02_threshold"]],
    ["reviewers", ["evaluation.p03_reviewers", "evaluation.p39_reviewer_organisations", "evaluation.p10_read_access", "evaluation.p11_anonymity", "evaluation.p28_rubric_bands"]],
    ["timing", ["evaluation.p06_cadence", "evaluation.p07_stage2_window", "evaluation.p08_notification_deadline", "evaluation.p24_effective_score"]],
    ["committee", ["evaluation.p15_irc_members", "evaluation.p16_voting", "evaluation.p14_irc_exemptions"]],
    ["assistance", ["evaluation.p21_inference", "evaluation.p23_precheck", "evaluation.p75_agent_content_reads", "evaluation.p77_mcp_binding_actions", "evaluation.p42_calibration_consent"]],
  ],
  money: [
    ["amounts", ["money.amount_criteria", "money.p04_grant_range", "money.p05_recipient_cap", "money.p27_hardship_contribution"]],
    ["payments", ["money.p34_payment_evidence", "money.p59_payment_target", "money.p36_bank_change_hold"]],
    ["milestones", ["money.p65_partial_claim_evidence", "money.p66_reallocation", "money.p67_unclaimed_balances"]],
  ],
  contract: [
    ["agreement", ["contract.p29_instrument", "contract.p44_payment_nature", "contract.flow_down"]],
    ["signing", ["contract.p30_signature_cascade", "contract.p49_signing_provider", "contract.p47_seal_level", "contract.p48_sealed_pdf"]],
  ],
  support: [
    ["help", ["support.p60_support_programme"]],
    ["complaints", ["support.p61_complaint_window", "support.p62_coordinator_response", "support.p63_escalation_window", "support.p64_irc_response"]],
  ],
  comms: [
    ["messages", ["comms.message_templates", "comms.faq", "comms.contact"]],
    ["channels", ["comms.p32_channels", "comms.p31_reminder_offsets", "comms.p33_escalation", "comms.p40_working_calendar"]],
    ["groups", ["comms.p35_group_removal_delay", "comms.p37_inbound_messages", "comms.p38_proximity_lists"]],
    ["public", ["comms.p50_funded_visibility", "comms.p51_finished_visibility", "comms.p52_public_feed", "comms.p54_aggregate_minimum", "comms.p76_directory_listing", "comms.p79_public_milestones"]],
  ],
};

/** The screens of `step`: their ids and the field definitions on each. */
function partsOf(step: string): { readonly id: string; readonly fields: FieldDef[] }[] {
  const all = fieldsOf(step);
  const plan = PARTS[step] ?? [];
  const placed = new Set(plan.flatMap(([, keys]) => keys));
  const parts = plan.map(([id, keys]) => ({ id, fields: all.filter((x) => keys.includes(x.key)) })).filter((x) => x.fields.length > 0);
  const rest = all.filter((x) => !placed.has(x.key));
  if (rest.length > 0) parts.push({ id: "rest", fields: rest });
  return parts;
}

/** The plain title of screen `id` of a step. */
function partTitle(id: string): string {
  return labelOr(`creator.part.${id}`, () => t.label("creator.part.rest"));
}

/** The organisation's funding card defaults, or null when none are set or they cannot be read. */
async function fundingDefaults(): Promise<FundingDefaults | null> {
  try {
    const r = await fetch(FUNDING_PATH, { credentials: "same-origin", cache: "no-store", redirect: "error" });
    return r.ok ? (decodeFunding(await r.json())?.defaults ?? null) : null;
  } catch {
    return null;
  }
}

/**
 * The value a pending narrative shows: its text for a text field, else the
 * value its canonical JSON text spells, such as the P-09 criteria (Daniel,
 * 2026-11-07). Text that does not parse shows as an empty value.
 */
function pendingValue(f: FieldDef, text: string): unknown {
  if (f.shape.t === "text") return text;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/** Mounts step page `step` of programme `p`. */
export function mount(p: string, step: string): void {
  const s = CREATOR_STEPS.find((x) => x.id === step);
  if (s === undefined) return;
  // One heading, the step's name, under "Step n of 11" and its bar, as
  // the onboarding questions show their progress.
  const name = labelOr(`creator.step.${s.id}`, () => t.label("creator.step.unnamed"));
  const { main, alert } = frame({ title: name, alertId: "creator-error" });
  document.title = stepTitle(s);
  main.classList.add("step-page");
  const notOpen = h("div", {});
  const nextBox = h("span", {});
  const frozen = h("div", {});
  const stepOf = t.label("creator.step.of", { n: String(s.number), total: String(CREATOR_STEPS.length) });
  const progress = progressBar(s.number, CREATOR_STEPS.length, stepOf, "creator-step-progress");
  // One progress line: "Step n of 11 · Part p of m" above the bar.
  const progressLine = progress.querySelector("#creator-step-progress-label");
  progressLine?.setAttribute("aria-live", "polite");
  main.prepend(overviewLink(p), progress);
  main.append(notOpen, frozen);

  /** Shows the report's state of every step, and whether the next one opens. */
  const showState = (r: Report | null): void => {
    const states = stepStates(r);
    nextBox.replaceChildren(nextControl(p, s.id, states));
    const mine = states.find((x) => x.id === s.id);
    notOpen.replaceChildren(...(mine !== undefined && !mine.open ? [notOpenNote()] : []));
  };
  const fieldsBox = h("div", { id: "creator-fields" });
  const status = statusRegion("creator-step-status");
  const checks = h("ul", { id: "creator-step-checks", "aria-label": t.label("creator.step.checks") });
  const write = queue();
  let draft: Draft | null = null;
  let shown: Shown[] = [];
  let defaults: FundingDefaults | null = null;

  const parts = partsOf(step);
  let part = 0;
  const partNav = h("div", { class: "step-parts-line" });
  const partBoxes: HTMLElement[] = [];
  // Back is the quiet underlined link of the question pages, which no kit variant draws.
  const back = h("button", { type: "button", id: "creator-part-back", class: "question-link" }, [t.label("creator.part.back")]);

  /** Shows screen `n` of the step and its primary. */
  const showPart = (n: number): void => {
    part = Math.max(0, Math.min(n, parts.length - 1));
    partBoxes.forEach((b, i) => b.toggleAttribute("hidden", i !== part));
    if (progressLine !== null) {
      progressLine.textContent =
        parts.length > 1
          ? t.label("creator.progress.step_part", { step: stepOf, part: t.label("creator.part.of", { n: String(part + 1), total: String(parts.length) }) })
          : stepOf;
    }
    partNav.querySelectorAll("[data-show-part]").forEach((b) => {
      if (b.getAttribute("data-show-part") === String(part)) b.setAttribute("aria-current", "step");
      else b.removeAttribute("aria-current");
    });
    const last = part === parts.length - 1;
    save.textContent = last ? t.label("creator.step.save") : t.label("creator.step.save_next");
    back.toggleAttribute("hidden", part === 0);
    nextBox.toggleAttribute("hidden", !last);
  };

  const render = (d: Draft): void => {
    clearProblems(fieldsBox);
    const facts = new Map<string, HTMLElement>();
    shown = parts.flatMap((x) => x.fields).flatMap((f) => {
      const fact = d.status === "active" ? null : valueFact(f, draftValue(d, f.key), false);
      if (fact !== null) {
        facts.set(f.key, fact);
        return [];
      }
      const pendingText = Object.hasOwn(d.pendingNarratives, f.key) ? d.pendingNarratives[f.key] : undefined;
      const held = pendingText === undefined ? draftValue(d, f.key) : pendingValue(f, pendingText);
      const suggest = SUGGESTED[f.key];
      const suggestion = held === null && defaults !== null && suggest !== undefined && d.status !== "active" ? suggest(defaults) : null;
      const value = suggestion ?? held;
      const editor = fieldEditor(f, value, { mark: true, prefix: `f.${f.key}` });
      if (suggestion !== null) {
        editor.notes.append(h("p", { class: "fstp-note", "data-note": "funding-default" }, [t.label("creator.funding.suggested")]));
      }
      const note = afterApprovalNote(f.key, d.status);
      if (note !== null) {
        editor.notes.append(note);
      }
      const item: Shown = { key: f.key, editor, pending: pendingText !== undefined, suggested: suggestion !== null };
      if (item.pending) {
        item.editor.notes.append(h("p", { class: "fstp-note", "data-note": "template" }, [t.label("creator.narrative.pending")]));
      } else if (NARRATIVE_KEYS.includes(f.key) && draftValue(d, f.key) !== null && d.status !== "active") {
        addEditNarrative(item);
      }
      return [item];
    });
    partBoxes.length = 0;
    parts.forEach((x, i) => {
      const mine = shown.filter((y) => x.fields.some((z) => z.key === y.key));
      const title = h("h3", { id: `creator-part-${i}-title` }, [partTitle(x.id)]);
      const box = h("section", { class: "step-part", "data-part": String(i), "aria-labelledby": `creator-part-${i}-title` }, [
        ...(parts.length > 1 ? [title] : []),
        ...(x.id === "fixed" ? [h("p", { class: "fstp-hint" }, [t.label("creator.part.fixed_intro")])] : []),
      ]);
      const pending = mine.filter((y) => y.pending);
      if (pending.length > 0) box.append(acceptAll(pending));
      for (const f of x.fields) {
        const el = facts.get(f.key) ?? mine.find((y) => y.key === f.key)?.editor.root;
        if (el !== undefined) box.append(el);
      }
      partBoxes.push(box);
    });
    fieldsBox.replaceChildren(...partBoxes);
    // "Part n of m", with Back and Save and continue to move. A person who
    // wants another part opens "All parts": full-width rows, never links.
    const all = h("details", { class: "step-parts-all" });
    partNav.replaceChildren(
      ...(parts.length > 1
? [all] : []),
    );
    all.append(
      h("summary", {}, [t.label("creator.part.all")]),
      h(
        "ol",
        { class: "step-parts", "aria-label": t.label("creator.part.nav") },
        parts.map((x, i) => {
          const b = h("button", { type: "button", class: "step-parts__row", "data-show-part": String(i) }, [
            h("span", { class: "studio-step__n" }, [String(i + 1)]),
            h("span", { class: "studio-step__name" }, [partTitle(x.id)]),
          ]);
          b.addEventListener("click", () => {
            showPart(i);
            all.removeAttribute("open");
          });
          return h("li", {}, [b]);
        }),
      ),
    );
    showPart(part);
    frozen.replaceChildren(...(d.status === "active" ? [frozenNote()] : []));
  };

  /**
   * One action per screen, `[data-action="accept-narrative"]`: it accepts
   * the template text of every field on the screen a person has not edited.
   * Template text is never applied silently: until accepted or saved as
   * edited, the draft holds no value for the field (TH-49). An edited field
   * is saved with the step instead.
   */
  const acceptAll = (items: readonly Shown[]): HTMLElement => {
    const note = h("p", { class: "fstp-note", role: "status" }, [t.label("creator.narrative.pending_all")]);
    const accept = button({ kind: "plain", data: { "data-action": "accept-narrative" }, label: t.label("creator.narrative.accept_all"), variant: "secondary" });
    const box = h("div", { class: "step-template" }, [note, accept]);
    accept.addEventListener("click", () => {
      // The button leaves at once, so it cannot be pressed twice.
      accept.remove();
      note.textContent = t.label("creator.narrative.accepting");
      void write(async () => {
        hush(alert);
        for (const item of items) {
          if (!item.pending || item.editor.touched()) continue;
          const d = draft;
          if (d === null) return;
          const o = await call("creator.accept_narrative", [p, item.key], { base: d.revision }, anyObject);
          if (report(alert, o)) {
            note.textContent = t.label("creator.narrative.pending_all");
            box.append(accept);
            return;
          }
          const fresh = await loadDraft(p, alert);
          if (fresh !== null) draft = fresh;
          item.pending = false;
          item.editor.notes.querySelector("[data-note=\"template\"]")?.remove();
        }
        note.textContent = t.label("creator.narrative.accepted");
      });
    });
    return box;
  };

  /**
   * The edit button of narrative text the draft holds (Daniel,
   * 2026-11-15): it sends `creator.edit_narrative` with the editor's text.
   * Like every edit it voids the acknowledgements and the activation
   * request (I-66), which the note says.
   */
  const addEditNarrative = (item: Shown): void => {
    const note = h("p", { class: "fstp-note", role: "status" });
    const edit = button({
      kind: "action",
      data: { "data-action": "edit-narrative" },
      label: t.label("creator.narrative.edit"),
      variant: "secondary",
      onFailure: failed(alert),
      onPress: () =>
        write(async () => {
          const d = draft;
          if (d === null) return;
          hush(alert);
          clearProblems(item.editor.root);
          const r = item.editor.read();
          if (!r.ok) {
            warn(alert, t.label("creator.step.problems"));
            showProblems(r.problems);
            return;
          }
          const o = await call("creator.edit_narrative", [p, item.key], { base: d.revision, value: r.value }, anyObject);
          if (report(alert, o)) return;
          const fresh = await loadDraft(p, alert);
          if (fresh !== null) {
            draft = fresh;
          }
          note.textContent = t.label("creator.narrative.edited");
        }),
    });
    // The button shows once a person edits the text, not before.
    edit.hidden = true;
    item.editor.root.addEventListener("input", () => {
      edit.hidden = false;
    });
    item.editor.notes.append(edit, note);
  };

  /** The fields a person changed, or the problems of what they entered. */
  const changes = (): { readonly fields: { field: string; value: unknown }[]; readonly problems: Problem[] } => {
    const fields: { field: string; value: unknown }[] = [];
    const problems: Problem[] = [];
    for (const x of shown) {
      if (!x.editor.touched() && !x.suggested) continue;
      const r = x.editor.read();
      if (!r.ok) {
        problems.push(...r.problems);
      } else if (canonicalJson(r.value) !== x.editor.initial || x.pending || x.suggested) {
        fields.push({ field: x.key, value: r.value });
      }
    }
    return { fields, problems };
  };

  const showChecks = async (): Promise<void> => {
    const r = await loadReport(p, alert);
    showState(r);
    const mine = r === null ? [] : r.results.filter((x) => stepOfResult(x) === step);
    checks.replaceChildren(
      ...mine.map((x) =>
        h("li", { "data-check": x.check, "data-severity": x.severity }, [
          h("strong", {}, [x.severity === "failure" ? t.label("creator.severity.failure") : t.label("creator.severity.warning")]),
          " ",
          ...checkSummary(x),
        ]),
      ),
    );
  };

  const save = button({
    kind: "action",
    id: "creator-step-save",
    label: t.label("creator.step.save"),
    variant: "primary",
    onFailure: failed(alert),
    onPress: () =>
      write(async () => {
        const d = draft;
        if (d === null) return;
        hush(alert);
        status.removeAttribute("data-state");
        status.textContent = t.label("creator.step.saving");
        clearProblems(fieldsBox);
        const { fields, problems } = changes();
        if (problems.length > 0) {
          warn(alert, t.label("creator.step.problems"));
          status.setAttribute("data-state", "invalid");
          status.textContent = "";
          showProblems(problems);
          return;
        }
        if (fields.length > 0) {
          const o = await call("creator.save_fields", [p], { base: d.revision, fields }, anyObject);
          if (report(alert, o)) {
            status.setAttribute("data-state", "refused");
            status.textContent = "";
            return;
          }
          const fresh = await loadDraft(p, alert);
          if (fresh === null) {
            status.setAttribute("data-state", "refused");
            status.textContent = "";
            return;
          }
          draft = fresh;
          render(fresh);
        }
        await showChecks();
        status.textContent = t.label("creator.step.saved");
        status.setAttribute("data-state", "saved");
        if (part < parts.length - 1) showPart(part + 1);
      }),
  });

  back.addEventListener("click", () => showPart(part - 1));
  const actions = h("div", { class: "question-actions" }, [save, back, nextBox]);
  main.append(h("p", { class: "question-help" }, [labelOr(`creator.intro.${step}`, () => t.label("creator.step.intro"))]), partNav, fieldsBox);
  if (step === "people") {
    main.append(inviteSection(p, alert));
  }
  // The checks sit inline above the primary, and only when there are some.
  main.append(checks, actions, status);

  void write(async () => {
    if (step === "funder") {
      defaults = await fundingDefaults();
    }
    const d = await loadDraft(p, alert);
    if (d === null) return;
    draft = d;
    render(d);
    // The report on load says which steps open. A report the cell cannot
    // give leaves the later steps locked, with no alert: the save shows
    // its own outcome.
    const o = await call("creator.get_report", [p], undefined, (v) => readReport(v) !== null);
    showState(o.kind === "done" ? readReport(o.body) : null);
    ready(main);
  });
}
