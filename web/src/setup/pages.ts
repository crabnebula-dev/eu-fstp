// The pages of the programme set-up wizard and the set-up progress page
// (`docs/design/11-programme-setup-wizard.md`; R-PG-01, I-66, I-67,
// SoD-01 to SoD-09, R-PC-03, ADR-021).
//
// - `/app/setup/new`, stage 1: a tenant admin opens the draft
//   (`creator.open_draft`, with its step-up) and invites the programme
//   manager by exact email (`creator.invite`, with the role dates).
// - `/app/programmes/{p}/setup/{stage}`, stages 2 to 7: the programme
//   manager fills the creator steps of each stage (`creator.save_fields`),
//   builds the team (`creator.invite`), and requests activation
//   (`creator.request_activation`) on Review and confirm.
// - `/app/programmes/{p}/setup/progress`: the nine milestones and the team
//   status, from the draft, the report, the invitation list and
//   `call.list`.
//
// The wizard only drives the creator operations. It forks none of their
// logic: the field editors, the draft and report reads and the review
// parts are the creator's own. ADR-021: before activation the cell
// refuses `creator.open_draft`, `creator.invite` and `roles.grant`, and
// the page says so in words through the creator's outcome text. The
// home page shows the way here only once the organisation is active.

import { h } from "../core/dom.js";
import { progressBar, stepper } from "../ui/kit.js";
import { button, buttonGroup } from "../ui/button.js";
import { badge, banner, statusRegion } from "../ui/feedback.js";
import { choice, inputEl } from "../ui/form.js";
import { section } from "../ui/layout.js";
import { linkRows } from "../ui/list.js";
import { clearProblems, fieldEditor, showProblems, type FieldEditor, type Problem } from "../creator/editor.js";
import { fieldOf, fieldsOf, type FieldDef } from "../creator/fields.js";
import { busy, frame, go, hush, ready, warn } from "../creator/frame.js";
import { labelOr, t as ct } from "../creator/i18n.js";
import { canonicalJson, draftValue, programmeName, readOpened, readProgrammes, readReport, stepOfResult, type Draft, type Report, type ReportResult } from "../creator/model.js";
import { anyObject, call, report } from "../creator/ops.js";
import { checkText, link, loadDraft, loadReport, queue, PATHS } from "../creator/pages/common.js";
import { offerOverride } from "../creator/pages/approvals.js";
import { reviewParts } from "../creator/pages/review.js";
import { STUDIO_PATHS } from "../studio/view.js";
import { readWaitingCalls } from "../studio/model.js";
import { record } from "../creator/model.js";
import { plausibleEmail, readInvitations, type InvitationRow } from "../people/model.js";
import { roleLabel } from "../people/i18n.js";
import { attachHelp, labelWithInlineHelp } from "../help/help.js";
import { t } from "./i18n.js";
import {
  ROLE_GROUPS,
  SETUP_PATHS,
  STAGES,
  afterSubStep,
  datesProblem,
  endMicros,
  managers,
  milestones,
  nextStage,
  previousStage,
  refusedLine,
  sodLines,
  stageStates,
  startMicros,
  subStepIndex,
  subStepOfResult,
  subStepPath,
  subStepsOf,
  todayOf,
  type DraftStageId,
  type SubStep,
  type StageState,
} from "./model.js";
import {
  approverNotice,
  approverOverrideSlot,
  milestoneList,
  milestoneStrip,
  numberedName,
  reviewRows,
  stageBar,
  stageName,
  statusTable,
  sodItems,
  summaryPanel,
  teamTables,
  wizardLayout,
} from "./view.js";

/** The team of `p`, or null when the read failed. A failure is not shown: a page reads the team for its summary only. */
async function loadTeam(p: string): Promise<InvitationRow[] | null> {
  const o = await call("creator.invitations", [p], undefined, (v) => readInvitations(v) !== null);
  return o.kind === "done" ? readInvitations(o.body) : null;
}

/**
 * The report a save just read, handed to the part or stage it moves to.
 * Each report read counts against the per-account limit on identity
 * questions, so a move reads it once, not twice. Taken once, and only
 * for the same programme and draft revision.
 */
let handoff: { readonly p: string; readonly revision: string; readonly report: Report } | null = null;

/** The handed-off report of `p` at `revision`, once, or null. */
function takeHandoff(p: string, revision: string): Report | null {
  const h0 = handoff;
  handoff = null;
  return h0 !== null && h0.p === p && h0.revision === revision ? h0.report : null;
}

/** The report of `p`, or null, with no alert: a draft whose report is not ready leaves later stages locked. */
async function quietReport(p: string): Promise<Report | null> {
  const o = await call("creator.get_report", [p], undefined, (v) => readReport(v) !== null);
  return o.kind === "done" ? readReport(o.body) : null;
}

/** The stage states of a draft. */
function statesOf(d: Draft | null, r: Report | null): readonly StageState[] {
  return stageStates(r, d !== null, d !== null && (d.activationRequested || d.status === "active"));
}

/** Shows that a press of an action button failed before the cell answered. */
function failedPress(alert: HTMLElement): () => void {
  return () => warn(alert, ct.label("outcome.network"));
}

/**
 * A labelled control in the token sheet's `.field` form, with its help
 * (SA-13). The kit field has no place for the help, so this stays here.
 */
function field(id: string, label: string, control: HTMLElement, hint: string | null, help: string): HTMLElement {
  const parts: HTMLElement[] = labelWithInlineHelp(control, label, help);
  if (hint !== null) {
    parts.push(h("span", { class: "hint", id: `${id}-hint` }, [hint]));
    control.setAttribute("aria-describedby", `${id}-hint`);
  }
  return h("div", { class: "field" }, [...parts, control]);
}

/** The role date controls: start, required, and an optional end. */
function dateControls(prefix: string): { readonly root: HTMLElement; readonly start: HTMLInputElement; readonly end: HTMLInputElement } {
  const start = inputEl({ id: `${prefix}-start`, type: "date", required: true, value: todayOf(Date.now()) });
  const end = inputEl({ id: `${prefix}-end`, type: "date" });
  const root = h("div", { class: "row-2" }, [
    field(`${prefix}-start`, t.label("setup.dates.start"), start, t.label("setup.dates.start_hint"), "help.wizard.role_start"),
    field(`${prefix}-end`, t.label("setup.dates.end"), end, t.label("setup.dates.end_hint"), "help.wizard.role_end"),
  ]);
  return { root, start, end };
}

/**
 * The `start` and `end` members of a `creator.invite` body from the date
 * controls, or shows why not in `alert` and returns null.
 */
function datesBody(alert: HTMLElement, start: HTMLInputElement, end: HTMLInputElement): { start: string; end: string | null } | null {
  const problem = datesProblem(start.value, end.value);
  if (problem !== null) {
    warn(alert, t.label(problem === "start" ? "setup.dates.start_invalid" : problem === "end" ? "setup.dates.end_invalid" : "setup.dates.order"));
    (problem === "start" ? start : end).focus();
    return null;
  }
  const s = startMicros(start.value);
  if (s === null) return null;
  return { start: s, end: end.value === "" ? null : endMicros(end.value) };
}

// ---------------------------------------------------------------------------
// Stage 1, Start
// ---------------------------------------------------------------------------

/** The screens of `/app/setup/new`, one question each, then the confirmation. */
const START_SCREENS = ["name", "profile", "manager", "dates", "confirm"] as const;
type StartScreen = (typeof START_SCREENS)[number];

/**
 * Mounts `/app/setup/new`: a tenant admin opens the draft and invites its
 * programme manager, one question per screen. Nothing is sent until the
 * last screen: the answers live in this page only, and the draft opens
 * with `creator.open_draft`, then `creator.invite`, as before.
 */
export function mountStart(): void {
  const { main, alert } = frame({ title: t.label("setup.title.new"), alertId: "setup-error" });
  main.classList.add("question-page");
  const title = main.getElementsByTagName("h1")[0];
  const name = inputEl({ id: "setup-name", type: "text", autocomplete: "off", required: true });
  const email = inputEl({ id: "setup-pm-email", type: "email", autocomplete: "off", spellcheck: "false", required: true });
  const dates = dateControls("setup-pm");
  const submit = button({
    kind: "action",
    id: "setup-open",
    label: t.label("setup.start.submit"),
    variant: "primary",
    onFailure: failedPress(alert),
    onPress: async () => {
      for (const screen of START_SCREENS) {
        if (!valid(screen)) { if (shown !== screen) show(screen); valid(screen); return; }
      }
      const d = datesBody(alert, dates.start, dates.end);
      if (d === null) return;
      const o = await call("creator.open_draft", [], { name: name.value.trim() }, (v) => readOpened(v) !== null);
      if (report(alert, o) || o.kind !== "done") return;
      const p = readOpened(o.body);
      if (p === null) return;
      status.textContent = t.label("setup.start.opened");
      const invite = await call("creator.invite", [p], { email: email.value.trim(), role: "programme_manager", start: d.start, end: d.end }, anyObject);
      if (report(alert, invite)) {
        warn(alert, t.label("setup.start.invite_failed"));
        return;
      }
      go(SETUP_PATHS.progress(p));
    },
  });
  const status = statusRegion({ id: "setup-start-status" });
  const existing = h("ul", { id: "setup-existing", class: "question-facts" });
  const body = h("div", { class: "question-body", id: "setup-body" });
  let shown: StartScreen = "name";
  main.append(body);

  /** Checks the answer of `screen`; shows why not in `alert`. */
  const valid = (screen: StartScreen): boolean => {
    hush(alert);
    if (screen === "name") {
      const ok = name.value.trim() !== "";
      name.toggleAttribute("aria-invalid", !ok);
      if (!ok) { warn(alert, t.label("setup.start.name_invalid")); name.focus(); }
      return ok;
    }
    if (screen === "manager") {
      const ok = plausibleEmail(email.value.trim());
      email.toggleAttribute("aria-invalid", !ok);
      if (!ok) { warn(alert, t.label("setup.email.invalid")); email.focus(); }
      return ok;
    }
    if (screen === "dates") return datesBody(alert, dates.start, dates.end) !== null;
    return true;
  };

  /** One row of the confirmation: the words, the answer and a way back to its screen. */
  const answer = (label: string, value: string, screen: StartScreen): HTMLElement => {
    const change = button({ kind: "plain", label: t.label("setup.start.change"), variant: "ghost", data: { "data-change": screen } });
    change.addEventListener("click", () => show(screen));
    return h("div", {}, [h("dt", {}, [label]), h("dd", {}, [h("span", {}, [value]), change])]);
  };

  const show = (screen: StartScreen): void => {
    shown = screen;
    hush(alert);
    const n = START_SCREENS.indexOf(screen) + 1;
    if (title !== undefined) title.textContent = t.label(`setup.start.q.${screen}`);
    document.title = t.label(`setup.start.q.${screen}`);
    const progress = progressBar(n, START_SCREENS.length,
      t.label("setup.start.of", { n: String(n), total: String(START_SCREENS.length) }), "setup-progress-bar");
    main.querySelector("#setup-progress-bar")?.remove();
    main.prepend(progress);
    const before = START_SCREENS[n - 2];
    const back = before === undefined
      ? button({ kind: "link", href: "/app/", id: "setup-back", label: t.label("setup.start.back"), variant: "ghost" })
      : button({ kind: "plain", id: "setup-back", label: t.label("setup.start.back"), variant: "ghost" });
    if (before !== undefined) back.addEventListener("click", () => show(before));
    const next = button({ kind: "plain", id: "setup-continue", label: t.label("setup.start.continue"), variant: "primary" });
    const after = START_SCREENS[n];
    next.addEventListener("click", () => { if (valid(screen) && after !== undefined) show(after); });
    const help = (key: string): HTMLElement => h("p", { class: "question-help" }, [t.label(key)]);
    let content: HTMLElement[];
    let primary: HTMLElement = next;
    let focus: HTMLElement | null = null;
    if (screen === "name") {
      content = [help("setup.start.name_hint"), field("setup-name", t.label("setup.start.name"), name, null, "help.wizard.programme_name")];
      focus = name;
    } else if (screen === "profile") {
      content = [help("setup.start.ready_intro"), h("dl", { class: "review-saved", id: "setup-facts" }, [
        h("div", {}, [h("dt", {}, [t.label("setup.summary.profile")]), h("dd", {}, [t.label("setup.summary.profile_value")])]),
      ]), h("p", { class: "question-note" }, [t.label("setup.start.profile_hint")])];
    } else if (screen === "manager") {
      content = [help("setup.start.pm.intro"), field("setup-pm-email", t.label("setup.email"), email, t.label("setup.email.hint"), "help.wizard.manager_email"),
        h("p", { class: "question-note" }, [t.label("setup.start.pm.self")])];
      focus = email;
    } else if (screen === "dates") {
      content = [help("setup.start.dates_intro"), dates.root];
      focus = dates.start;
    } else {
      const end = dates.end.value === "" ? t.label("setup.dates.from", { start: dates.start.value }) : t.label("setup.dates.range", { start: dates.start.value, end: dates.end.value });
      content = [help("setup.start.confirm_intro"), h("dl", { class: "review-saved", id: "setup-answers" }, [
        answer(t.label("setup.start.name"), name.value.trim(), "name"),
        answer(t.label("setup.start.pm.title"), email.value.trim(), "manager"),
        answer(t.label("setup.start.role_dates"), end, "dates"),
      ]), h("p", { class: "question-note" }, [t.label("setup.start.next.short")]),
      h("p", { class: "question-note" }, [t.label("setup.approver.body")]),
      h("p", { class: "stepup-note question-note" }, [t.label("setup.stepup_note")])];
      primary = submit;
    }
    const aside = screen === "name" && existing.childElementCount > 0
      ? [h("div", { class: "question-aside" }, [
        section({ id: "setup-existing-section", titleId: "setup-existing-title", title: t.label("setup.start.existing.title"), body: [existing] }),
      ])]
      : [];
    body.replaceChildren(...content, h("div", { class: "question-actions" }, [primary, back]), status, ...aside);
    (focus ?? title)?.focus();
  };

  title?.setAttribute("tabindex", "-1");
  show("name");
  void (async () => {
    const o = await call("creator.list_programmes", [], undefined, (v) => readProgrammes(v) !== null);
    const rows = o.kind === "done" ? (readProgrammes(o.body) ?? []) : [];
    existing.replaceChildren(
      ...rows.map((r) => h("li", { "data-programme": r.id }, [link(SETUP_PATHS.progress(r.id), t.label("setup.start.existing.link", { name: programmeName(null, r.name) ?? ct.label("creator.programme.untitled") }))])),
    );
    if (shown === "name" && rows.length > 0) show("name");
    ready(main);
  })();
}

// ---------------------------------------------------------------------------
// Stages 2 to 6
// ---------------------------------------------------------------------------

/** One field editor on a stage page. */
interface Shown {
  readonly key: string;
  readonly editor: FieldEditor;
  pending: boolean;
}

/** The value a pending narrative shows, as the creator step page shows it. */
function pendingValue(f: FieldDef, text: string): unknown {
  if (f.shape.t === "text") return text;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/**
 * The page frame of a stage of programme `p`: heading, stage bar and the
 * layout. The review page has no summary panel: its own list of the
 * stages takes that place.
 */
function stageFrame(p: string, id: DraftStageId): {
  readonly main: HTMLElement;
  readonly alert: HTMLElement;
  readonly stage: HTMLElement;
  show(d: Draft | null, r: Report | null, team: readonly InvitationRow[] | null): void;
} {
  const { main, alert } = frame({ title: t.label("setup.title"), alertId: "setup-error" });
  document.title = t.label("setup.document_title", { stage: numberedName(id) });
  let bar = stageBar(p, statesOf(null, null), id);
  const stage = h("section", { id: "setup-stage", "aria-labelledby": "setup-stage-title", "data-stage": id }, [
    h("h2", { id: "setup-stage-title" }, [stageName(id)]),
    h("p", {}, [t.label(`setup.intro.${id}`)]),
  ]);
  const aside = id !== "review";
  let summary = aside ? summaryPanel(statesOf(null, null), { programme: p, draft: null, team: null }, id) : h("div", { hidden: true });
  const layout = aside ? wizardLayout(stage, summary) : h("div", { class: "wizard wizard--single" }, [stage]);
  main.append(bar, layout);
  return {
    main,
    alert,
    stage,
    show(d, r, team) {
      const states = statesOf(d, r);
      const freshBar = stageBar(p, states, id);
      bar.replaceWith(freshBar);
      bar = freshBar;
      if (!aside) return;
      const freshSummary = summaryPanel(states, { programme: p, draft: d, team }, id);
      summary.replaceWith(freshSummary);
      summary = freshSummary;
    },
  };
}

/** The sub-step the page address names in its `part`, or null. */
function wantedPart(): string | null {
  return new URLSearchParams(location.search).get("part");
}

/**
 * The sub-step navigation of a stage, the kit stepper on one line: the
 * sub-steps before the current one link back, and every one does once the
 * stage is done.
 */
function subStepBar(p: string, id: DraftStageId, subs: readonly SubStep[], at: number, stageDone: boolean): HTMLElement {
  const items = subs.map((x, i) => {
    const current = i === at;
    const open = !current && (i < at || stageDone);
    return {
      key: x.id,
      name: t.label(`setup.sub.${x.id}`),
      status: current ? t.label("setup.sub.current") : i < at || stageDone ? t.label("setup.stage.done") : t.label("setup.stage.upcoming"),
      state: i < at || (stageDone && !current) ? ("done" as const) : current ? ("todo" as const) : ("locked" as const),
      href: open ? subStepPath(p, id, subs, i) : null,
      current,
      attrs: { "data-part": x.id, ...(current ? { "aria-current": "step" } : {}) },
    };
  });
  const sub = subs[at];
  return stepper(items, {
    id: "setup-parts",
    label: t.label("setup.sub.nav", { stage: stageName(id) }),
    layout: "bar",
    compact: {
      done: at + 1,
      total: subs.length,
      text: t.label("setup.sub.of", { n: String(at + 1), total: String(subs.length), name: sub === undefined ? "" : t.label(`setup.sub.${sub.id}`) }),
    },
  });
}

/**
 * Mounts stage `id` of programme `p`, for the stages that hold creator
 * fields. A long stage shows one sub-step at a time (`subStepsOf`), named
 * by `?part=` in its address. Each "Save and continue" saves the fields of
 * its sub-step with `creator.save_fields`, which takes any subset of the
 * draft's fields, then opens the next sub-step. The last one moves to the
 * next stage once the report validates the stage, as before.
 */
export function mountStage(p: string, id: DraftStageId): void {
  if (id === "review") {
    mountReview(p);
    return;
  }
  const s = STAGES.find((x) => x.id === id);
  if (s === undefined) return;
  const subs = subStepsOf(s);
  const at = subStepIndex(subs, wantedPart());
  const sub = subs[at] ?? { id: "all", fields: [] };
  const split = subs.length > 1;
  const f = stageFrame(p, id);
  const { main, alert, stage } = f;
  const write = queue();
  const fieldsBox = h("div", { id: "setup-fields", "data-part": sub.id });
  const checks = h("ul", { id: "setup-checks", "aria-labelledby": "setup-checks-title" });
  const status = statusRegion({ id: "setup-stage-status" });
  const locked = h("div", {});
  const partsBox = h("div", {});
  let draft: Draft | null = null;
  let team: InvitationRow[] | null = null;
  let shown: Shown[] = [];

  const render = (d: Draft): void => {
    clearProblems(fieldsBox);
    shown = [];
    const editorOf = (def: FieldDef): HTMLElement => {
      const pendingText = Object.hasOwn(d.pendingNarratives, def.key) ? d.pendingNarratives[def.key] : undefined;
      const value = pendingText === undefined ? draftValue(d, def.key) : pendingValue(def, pendingText);
      // Values no list offers, such as the AI model, show as facts in words.
      const editor = fieldEditor(def, value, { mark: true, prefix: `f.${def.key}`, facts: pendingText === undefined });
      const item: Shown = { key: def.key, editor, pending: pendingText !== undefined };
      if (item.pending) addAccept(item);
      shown.push(item);
      return editor.root;
    };
    if (split) {
      // One sub-step: its fields, under the stepper that names it.
      const defs = sub.fields.map((k) => fieldOf(k)).filter((x): x is FieldDef => x !== null);
      fieldsBox.replaceChildren(section({ titleId: `setup-part-${sub.id}`, level: 3, title: t.label(`setup.sub.${sub.id}`), body: defs.map(editorOf), data: { "data-part": sub.id } }));
      return;
    }
    const blocks = s.steps.map((step) => {
      const title = labelOr(`creator.step.${step}`, () => ct.label("creator.step.unnamed"));
      // One plain section per creator step: no box inside the page.
      return section({ titleId: `setup-step-${step}`, level: 3, title, body: fieldsOf(step).map(editorOf), data: { "data-step": step } });
    });
    fieldsBox.replaceChildren(...blocks);
  };

  /** The template note and the accept button of a pending narrative (TH-49). */
  const addAccept = (item: Shown): void => {
    const note = h("p", { class: "fstp-note" }, [t.label("setup.narrative.pending")]);
    const accept = button({ kind: "plain", label: t.label("setup.narrative.accept"), variant: "secondary", data: { "data-action": "accept-narrative" } });
    accept.addEventListener("click", () => {
      accept.remove();
      void write(async () => {
        const d = draft;
        if (d === null) return;
        hush(alert);
        const o = await call("creator.accept_narrative", [p, item.key], { base: d.revision }, anyObject);
        if (report(alert, o)) {
          item.editor.notes.append(accept);
          return;
        }
        draft = (await loadDraft(p, alert)) ?? draft;
        item.pending = false;
        note.textContent = t.label("setup.narrative.accepted");
      });
    });
    item.editor.notes.append(note, accept);
  };

  /** The fields a person changed, or the problems of what they entered. */
  const changes = (): { readonly fields: { field: string; value: unknown }[]; readonly problems: Problem[] } => {
    const fields: { field: string; value: unknown }[] = [];
    const problems: Problem[] = [];
    for (const x of shown) {
      if (!x.editor.touched()) continue;
      const r = x.editor.read();
      if (!r.ok) {
        problems.push(...r.problems);
      } else if (canonicalJson(r.value) !== x.editor.initial || x.pending) {
        fields.push({ field: x.key, value: r.value });
      }
    }
    return { fields, problems };
  };

  /** The report results on this stage's steps. */
  const stageResults = (r: Report | null): ReportResult[] => (r === null ? [] : r.results.filter((x) => s.steps.some((st) => st === stepOfResult(x))));

  /**
   * Shows the checks of this sub-step, or of the whole stage on its last
   * sub-step, and returns whether the stage validates.
   */
  const showChecks = (r: Report | null): boolean => {
    const last = at >= subs.length - 1;
    const mine = stageResults(r).filter((x) => last || subStepOfResult(subs, x) === at);
    checks.replaceChildren(
      ...mine.map((x) =>
        h("li", { "data-check": x.check, "data-severity": x.severity }, [
          h("strong", {}, [x.severity === "failure" ? ct.label("creator.severity.failure") : ct.label("creator.severity.warning")]),
          " ",
          checkText(x.check, x.values, x.field),
        ]),
      ),
    );
    if (mine.length === 0) checks.append(h("li", {}, [t.label("setup.checks.none")]));
    const st = statesOf(draft, r).find((x) => x.id === id);
    return r !== null && st !== undefined && st.condition === "done";
  };

  const prev = previousStage(id);
  const next = nextStage(id);
  const save = button({
    kind: "action",
    id: "setup-continue",
    label: t.label("setup.continue"),
    variant: "primary",
    onFailure: failedPress(alert),
    onPress: () =>
      write(async () => {
        const d = draft;
        if (d === null) return;
        hush(alert);
        status.removeAttribute("data-state");
        status.textContent = t.label("setup.saving");
        clearProblems(fieldsBox);
        const { fields, problems } = changes();
        if (problems.length > 0) {
          warn(alert, ct.label("creator.step.problems"));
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
          if (fresh === null) return;
          draft = fresh;
          render(fresh);
        }
        const r = await loadReport(p, alert);
        f.show(draft, r, team);
        const done = showChecks(r);
        const after = afterSubStep(subs, at, stageResults(r), done);
        const moving = (): void => {
          handoff = r !== null && draft !== null ? { p, revision: draft.revision, report: r } : null;
        };
        if (after.kind === "sub") {
          status.setAttribute("data-state", "saved");
          moving();
          go(subStepPath(p, id, subs, after.sub));
          return;
        }
        if (after.kind === "stage" && next !== null && next !== "start") {
          status.setAttribute("data-state", "saved");
          moving();
          go(SETUP_PATHS.stage(p, next));
          return;
        }
        status.setAttribute("data-state", "failures");
        status.textContent = t.label(at >= subs.length - 1 ? "setup.stage_failures" : "setup.part_failures");
      }),
  });

  // Back goes to the sub-step before, or to the stage before.
  const back =
    at > 0
      ? [button({ kind: "link", href: subStepPath(p, id, subs, at - 1), label: t.label("setup.back", { stage: t.label(`setup.sub.${subs[at - 1]?.id ?? "all"}`) }), variant: "ghost" })]
      : prev !== null && prev !== "start"
        ? [button({ kind: "link", href: SETUP_PATHS.stage(p, prev), label: t.label("setup.back", { stage: stageName(prev) }), variant: "ghost" })]
        : [];
  const actions = buttonGroup({ buttons: [...back, save] });
  // One quiet way to every field at once, under the stage heading.
  stage.append(
    h("p", { class: "text-sm setup-editor-link" }, [link(STUDIO_PATHS.overview(p), t.label("setup.editor_link"), { id: "setup-editor-link" })]),
    partsBox,
    locked,
    fieldsBox,
  );
  const teamBox = h("div", {});
  if (id === "team") stage.append(teamBox);
  stage.append(
    h("h3", { id: "setup-checks-title" }, [t.label(split && at < subs.length - 1 ? "setup.checks.part_title" : "setup.checks.title")]),
    checks,
    actions,
    status,
    h("p", { class: "text-sm muted" }, [t.label("setup.saved_note")]),
  );

  void write(async () => {
    const d = await loadDraft(p, alert);
    if (d === null) return;
    draft = d;
    render(d);
    const r = takeHandoff(p, d.revision) ?? (await quietReport(p));
    team = await loadTeam(p);
    f.show(d, r, team);
    showChecks(r);
    const st = statesOf(d, r).find((x) => x.id === id);
    if (split) partsBox.replaceChildren(subStepBar(p, id, subs, at, st?.condition === "done"));
    locked.replaceChildren(
      ...(st?.condition === "locked" ? [banner({ tone: "neutral", live: "polite", data: { "data-note": "locked" }, body: [t.label("setup.locked")] })] : []),
    );
    if (id === "team") {
      teamBox.replaceWith(
        teamSection(p, alert, team ?? [], r, async () => {
          team = await loadTeam(p);
          f.show(draft, await quietReport(p), team);
          return team ?? [];
        }),
      );
    }
    ready(main);
  });
}

// ---------------------------------------------------------------------------
// Stage 5, Team
// ---------------------------------------------------------------------------

/**
 * The Team stage's add form, live checks and team tables
 * (design doc 11 section 6). `reload` reads the team again after an
 * invitation.
 */
function teamSection(
  p: string,
  alert: HTMLElement,
  initial: readonly InvitationRow[],
  r: Report | null,
  reload: () => Promise<readonly InvitationRow[]>,
): HTMLElement {
  let team: readonly InvitationRow[] = initial;
  const email = inputEl({ id: "setup-team-email", type: "email", autocomplete: "off", spellcheck: "false", required: true });
  const radios: HTMLInputElement[] = [];
  const groups = ROLE_GROUPS.map((g) =>
    h("fieldset", { "data-group": g.group }, [
      h("legend", {}, [t.label(`setup.team.group.${g.group}`)]),
      ...g.roles.map((role) => {
        const radio = choice({ type: "radio", id: `setup-role-${role}`, name: "setup-role", value: role, label: roleLabel(role), data: { "data-group": g.group } });
        radios.push(radio.control);
        return radio.root;
      }),
    ]),
  );
  const first = radios[0];
  if (first !== undefined) first.checked = true;
  const organisation = inputEl({ id: "setup-team-organisation", type: "text", inputmode: "numeric", autocomplete: "off" });
  const dates = dateControls("setup-team");
  const checkList = h("ul", { class: "check-list", id: "setup-sod" });
  // A plain button with `busy`: `live` turns `disabled` on and off while
  // an invitation runs, which `whileBusy` would undo when it ends.
  const add = button({ kind: "plain", id: "setup-team-add", label: t.label("setup.team.add"), variant: "secondary", describedBy: "setup-team-add-why" });
  const why = h("p", { id: "setup-team-add-why", class: "text-sm muted" }, [t.label("setup.team.add_hint")]);
  const added = statusRegion({ id: "setup-team-status" });
  const tables = h("div", {});
  const hints = h("div", {});
  const count = h("p", { id: "setup-team-count" });

  const chosen = (): string => radios.find((x) => x.checked)?.value ?? "";

  /** Draws the live checks for the current choice, and disables "Add to team" on a refusal. */
  const live = (): void => {
    const lines = sodLines(chosen(), email.value, team);
    checkList.replaceChildren(...sodItems(lines));
    const refused = refusedLine(lines);
    if (refused === null) {
      add.removeAttribute("disabled");
      why.textContent = t.label("setup.team.add_hint");
    } else {
      add.setAttribute("disabled", "");
      why.textContent = t.label("setup.team.refused_reason");
    }
  };

  const drawTeam = (): void => {
    const granted = team.filter((x) => x.state === "granted").length;
    count.textContent = t.label("setup.team.count", { people: String(team.length), granted: String(granted) });
    tables.replaceChildren(teamTables(team));
    const notes: HTMLElement[] = [];
    if (r !== null && r.results.some((x) => x.check === "RosterShort")) {
      notes.push(banner({ tone: "warning", data: { "data-hint": "roster-short" }, body: [t.label("setup.team.roster_short")] }));
    }
    if (managers(team) < 2) {
      notes.push(banner({ tone: "warning", data: { "data-hint": "call-approval" }, body: [t.label("setup.team.call_approval")] }));
    }
    hints.replaceChildren(...notes);
    live();
  };

  for (const x of radios) x.addEventListener("change", live);
  email.addEventListener("input", live);

  add.addEventListener(
    "click",
    busy(add, async () => {
      hush(alert);
      added.textContent = "";
      const address = email.value.trim();
      if (!plausibleEmail(address)) {
        warn(alert, t.label("setup.email.invalid"));
        email.setAttribute("aria-invalid", "true");
        email.focus();
        return;
      }
      email.removeAttribute("aria-invalid");
      const org = organisation.value.trim();
      if (org !== "" && !/^[0-9]{1,39}$/.test(org)) {
        warn(alert, t.label("setup.team.organisation_invalid"));
        organisation.focus();
        return;
      }
      if (refusedLine(sodLines(chosen(), address, team)) !== null) return;
      const d = datesBody(alert, dates.start, dates.end);
      if (d === null) return;
      const body: Record<string, unknown> = { email: address, role: chosen(), start: d.start, end: d.end };
      if (org !== "") body["organisation"] = org;
      const o = await call("creator.invite", [p], body, anyObject);
      if (report(alert, o)) return;
      added.textContent = t.label("setup.team.added", { email: address });
      email.value = "";
      team = await reload();
      drawTeam();
    }),
  );

  drawTeam();
  const roleLegend = h("legend", {}, [t.label("setup.team.role")]);
  const roleSet = h("fieldset", {}, [roleLegend, h("span", { class: "hint" }, [t.label("setup.team.role_hint")]), h("div", { class: "role-groups" }, groups)]);
  attachHelp(roleLegend, "setup-team-role", "help.wizard.role");
  return h("div", { id: "setup-team" }, [
    banner({ tone: "info", body: [t.label("setup.team.scope")] }),
    section({
      titleId: "setup-add-title",
      level: 3,
      title: t.label("setup.team.add.title"),
      body: [
        h("fieldset", {}, [h("legend", {}, [t.label("setup.team.person")]), field("setup-team-email", t.label("setup.email"), email, t.label("setup.email.hint"), "help.wizard.team_email")]),
        roleSet,
        field("setup-team-organisation", t.label("setup.team.organisation"), organisation, t.label("setup.team.organisation_hint"), "help.wizard.organisation"),
        dates.root,
        // The kit section has no live region, so the live checks stay a hand-built section.
        h("section", { class: "checks", "aria-labelledby": "setup-sod-title", "aria-live": "polite" }, [
          h("h4", { id: "setup-sod-title" }, [t.label("setup.sod.title")]),
          h("p", { class: "text-sm" }, [t.label("setup.sod.for")]),
          checkList,
        ]),
        buttonGroup({ buttons: [add] }),
        why,
        added,
        h("p", { class: "text-sm" }, [t.label("setup.sod.identity_note")]),
      ],
    }),
    section({
      id: "setup-team-so-far",
      titleId: "setup-team-title",
      level: 3,
      title: t.label("setup.team.so_far"),
      body: [count, tables, hints, approverNotice()],
    }),
  ]);
}

// ---------------------------------------------------------------------------
// Stage 7, Review and confirm
// ---------------------------------------------------------------------------

/** The previews of `reviewParts`, in its order. */
const PREVIEW_NAMES = ["guide", "public", "contract"] as const;

/** Mounts Review and confirm of programme `p` (design doc 11 section 7). */
function mountReview(p: string): void {
  const f = stageFrame(p, "review");
  const { main, alert, stage } = f;
  const overrideSlot = approverOverrideSlot();
  const write = queue();
  let draft: Draft | null = null;
  let team: InvitationRow[] | null = null;
  const parts = reviewParts(p, alert, write, {
    onRequested: () => go(SETUP_PATHS.progress(p)),
    onReport: (r) => f.show(draft, r, team),
  });
  const cards = h("div", { id: "setup-review-cards" });
  const programmeTitle = h("h3", { id: "setup-review-rows-title" }, [t.label("setup.review.programme")]);
  let notice = approverNotice();
  stage.append(
    h("h3", { id: "report-title" }, [t.label("setup.review.report")]),
    parts.summary,
    parts.list,
    programmeTitle,
    cards,
    h("h3", {}, [t.label("setup.review.previews")]),
    // Each preview folds, so the review stays one screen of decisions.
    ...parts.previews.map((x, i) =>
      h("details", { "data-preview": PREVIEW_NAMES[i] ?? "" }, [
        h("summary", {}, [ct.label(`creator.preview.${PREVIEW_NAMES[i] ?? "guide"}`)]),
        x,
      ]),
    ),
    h("h3", {}, [t.label("setup.review.next.title")]),
    h("ol", {}, [1, 2, 3, 4].map((n) => h("li", {}, [t.label(`setup.review.next.${n}`)]))),
    notice,
    overrideSlot,
    banner({ tone: "warning", body: [t.label("setup.review.changes")] }),
    h("p", { class: "text-sm" }, [t.label("setup.review.only_manager")]),
    h("p", { class: "stepup-note" }, [t.label("setup.stepup_note")]),
    buttonGroup({
      buttons: [
        button({ kind: "link", href: SETUP_PATHS.stage(p, "communications"), label: t.label("setup.back", { stage: stageName("communications") }), variant: "ghost" }),
        parts.request,
      ],
    }),
    parts.status,
    h("p", {}, [link(SETUP_PATHS.progress(p), t.label("setup.review.progress_link"), { id: "setup-progress-link" })]),
  );
  parts.request.textContent = t.label("setup.review.request");

  void write(async () => {
    team = await loadTeam(p);
    const { draft: d, report: r } = await parts.load();
    draft = d;
    f.show(d, r, team);
    // I-67: how many tenant admins remain outside the builders.
    const counted = approverNotice(d?.approvers ?? null);
    notice.replaceWith(counted);
    notice = counted;
    // ADR-022: a tenant admin who built the programme may approve it as an override.
    await offerOverride(overrideSlot, p, alert, () => go(SETUP_PATHS.progress(p)));
    cards.replaceChildren(reviewRows(statesOf(d, r), { programme: p, draft: d, team }));
    if (d !== null && r !== null) ready(main);
  });
}

// ---------------------------------------------------------------------------
// The progress page
// ---------------------------------------------------------------------------

/** The states of `call.list` for a programme, or null when unread. */
function callStates(v: unknown): ("DRAFT" | "APPROVED" | "PUBLISHED")[] | null {
  if (!Array.isArray(v)) return null;
  const out: ("DRAFT" | "APPROVED" | "PUBLISHED")[] = [];
  for (const x of v as unknown[]) {
    const s = record(x)?.["status"];
    if (s === "draft") out.push("DRAFT");
    else if (s === "approved") out.push("APPROVED");
    else if (s === "published") out.push("PUBLISHED");
    else return null;
  }
  return out;
}

/** Mounts `/app/programmes/{p}/setup/progress` (design doc 11 section 8). */
export function mountProgress(p: string): void {
  const { main, alert } = frame({ title: t.label("setup.title.progress"), alertId: "setup-error" });
  const overrideSlot = approverOverrideSlot();
  const head = h("p", { id: "setup-progress-status", class: "programme-line" });
  const body = h("div", {});
  main.append(head, body);

  void (async () => {
    const d = await loadDraft(p, alert);
    if (d === null) return;
    const r = await quietReport(p);
    const team = await loadTeam(p);
    // A call exists only once the programme is active, so a draft reads
    // no calls. The call staff read them (`call.list`); for anyone else
    // the call milestones show as not started.
    let calls: ("DRAFT" | "APPROVED" | "PUBLISHED")[] | null = [];
    if (d.status === "active") {
      const c = await call("call.list", [p], undefined, (v) => readWaitingCalls(v) !== null);
      calls = c.kind === "done" ? callStates(c.body) : null;
    }
    const status = d.status === "active" ? "active" : d.activationRequested ? "requested" : "draft";
    head.setAttribute("data-status", status);
    head.replaceChildren(
      h("span", { class: "programme-line__name" }, [programmeName(d) ?? ct.label("creator.programme.untitled")]),
      status === "active"
        ? badge({ tone: "success", text: t.label("setup.progress.status.active"), data: { "data-condition": "valid" } })
        : badge({ tone: "neutral", text: t.label(`setup.progress.status.${status}`), data: { "data-condition": "unknown" } }),
    );
    const clean = r !== null && r.results.every((x) => x.severity === "warning" && x.acknowledged);
    const ms = milestones({ drafted: true, clean, team, requested: d.activationRequested, active: d.status === "active", calls });
    const current = ms.find((m) => m.condition === "current");
    const parts: HTMLElement[] = [milestoneStrip(ms)];
    if (current !== undefined) {
      parts.push(
        banner({
          id: "setup-next",
          tone: "info",
          data: { "data-milestone": current.id },
          body: [h("strong", {}, [t.label("setup.progress.next_title")]), " ", t.label(`setup.milestone.next.${current.id}`)],
        }),
      );
    }
    parts.push(
      linkRows([
        { href: SETUP_PATHS.stage(p, "programme"), text: t.label("setup.progress.wizard_link"), attrs: { id: "setup-wizard-link" } },
        { href: PATHS.people(p), text: t.label("setup.progress.people_link"), attrs: { id: "setup-people-link" } },
        // ADR-030: the programme's logo page for its programme managers, and
        // the branding page for tenant admins. Each link shows only to a
        // viewer the page gate admits (SA-09).
        { href: `/app/programmes/${p}/logo`, text: t.label("setup.progress.logo_link"), attrs: { id: "setup-logo-link" } },
        { href: "/app/admin/branding", text: t.label("setup.progress.branding_link"), attrs: { id: "setup-branding-link" } },
      ]),
    );
    if (calls === null) parts.push(h("p", { class: "text-sm muted" }, [t.label("setup.progress.calls_unread")]));
    parts.push(
      section({ titleId: "setup-milestones-title", title: t.label("setup.progress.milestones"), body: [milestoneList(ms)] }),
      approverNotice(d.approvers),
      overrideSlot,
      section({
        titleId: "setup-team-status-title",
        title: t.label("setup.progress.team"),
        body: [
          h("p", {}, [t.label("setup.progress.team_intro")]),
          team === null ? h("p", {}, [t.label("setup.progress.team_unread")]) : statusTable(team, d.status === "active"),
          buttonGroup({
            buttons: [
              button({ kind: "plain", id: "setup-remind", label: t.label("setup.progress.remind"), variant: "secondary", disabled: true, describedBy: "setup-remind-why" }),
            ],
          }),
          h("p", { id: "setup-remind-why", class: "text-sm muted" }, [t.label("setup.progress.remind_why")]),
        ],
      }),
    );
    body.replaceWith(h("div", { id: "setup-progress" }, parts));
    // ADR-022: a tenant admin who built the programme may approve it as an override.
    await offerOverride(overrideSlot, p, alert, () => go(SETUP_PATHS.progress(p)));
    ready(main);
  })();
}
