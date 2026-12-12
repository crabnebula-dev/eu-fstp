// The review page, `/app/admin/onboarding/stages/review` (R-TN-01,
// SoD-07, SoD-14 to SoD-18; M4 design sections 2.2 J0 and 3.5).
//
// One calm page: a checklist of what activation needs, each with a status
// pill; the saved details with Change links back to their question; and
// one primary action. The primary records completion once the details are
// saved and both identities verified, then requests activation.
//
// Account ids stay hidden. When the platform team needs them to verify a
// person, they sit behind "Show reference for the platform team" with
// Copy. Signatories are granted in the question flow. The tools here sit
// under the signatory item and always list the current holders.
//
// The checklist (`#checklist-box`) and the saved details load and retry
// on their own, so one failed read never hides the other.
//
// `#activation` (`./signatories.ts`) holds the state. One
// tenant admin requests activation, and a tenant admin other than the
// requester approves it (SoD-18). Each needs a holder of Financial
// signatory and of Legal signatory (SoD-14, SoD-15).

import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { frame, hush } from "../../creator/frame.js";
import { anyObject, call, report } from "../../creator/ops.js";
import { badge } from "../../ui/feedback.js";
import { button } from "../../ui/button.js";
import { section } from "../../ui/layout.js";
import { loadSection } from "../../ui/section.js";
import { t } from "../i18n.js";
import { adminList } from "../admins.js";
import { questionPath, resumeAt, type Question } from "../questions.js";
import {
  accountNumber,
  checklist,
  missingSignatories,
  readAdmins,
  SIGNATORY_ROLES,
  type ActivationView,
  type AdminRow,
  type SignatoryRow,
} from "../model.js";
import { adminLabel, readSteps, sectionWords, statusesOf, verificationLabel, type Read } from "./common.js";
import { copy } from "./domain.js";
import { legalRead } from "./question.js";
import { memberNames, personName, type Names } from "./people.js";
import { STAGES } from "../journey.js";
import { quietRow } from "./journey.js";
import { CHANGE_PARAM } from "./question.js";
import { activationSection, loadActivation, loadSignatories, roleName, signatorySection, stateText } from "./signatories.js";

/** The items activation needs, in the order a person meets them. */
const NEEDS = ["steps", "second_admin", "verified", "signatories"] as const;
type Need = (typeof NEEDS)[number];

/** One saved detail: the words, the value and the question that changes it. */
interface Detail { readonly label: Label; readonly value: string; readonly question: Question }

/** The account ids of the admins, for the platform team, behind a disclosure with Copy. */
function references(admins: readonly AdminRow[], alert: HTMLElement): HTMLElement | null {
  const status = h("p", { class: "question-note", role: "status" });
  const rows = admins.flatMap((a) => {
    const number = accountNumber(a.account);
    if (number === null) return [];
    return [h("li", { "data-account": a.account }, [
      h("span", {}, [adminLabel(a.account, admins), " (", verificationLabel(a), ")"]),
      h("code", {}, [number]),
      copy(number, t.label("onboarding.review.copy_reference", { who: adminLabel(a.account, admins) }), alert, status),
    ])];
  });
  if (rows.length === 0) return null;
  return h("details", { class: "review-reference", id: "checklist-references" }, [
    h("summary", {}, [t.label("onboarding.review.references")]),
    h("p", { class: "question-note" }, [t.label("onboarding.review.references_intro")]),
    h("ul", { id: "checklist-accounts" }, rows),
    status,
  ]);
}

/**
 * The holders of each signatory role, in words: display names, "You" for
 * the signed-in admin, never an account number or handle (R-NF-04).
 */
export function holdersLine(rows: readonly SignatoryRow[], admins: readonly AdminRow[], names: Names): string {
  const missing = missingSignatories(rows);
  if (missing.length > 0) return t.label("onboarding.review.signatories_missing", { roles: missing.map(roleName).join(", ") });
  const who = (account: string): string =>
    personName(account, admins, names, admins.some((a) => a.account === account) ? "other_admin" : "member", true);
  const holders = [...new Set(rows.map((r) => r.account))];
  const only = holders.length === 1 ? holders[0] : undefined;
  if (only !== undefined) {
    return admins.some((a) => a.current && a.account === only)
      ? t.label("onboarding.review.both_roles_you")
      : t.label("onboarding.review.both_roles", { who: who(only) });
  }
  const lines = SIGNATORY_ROLES.map((role) =>
    t.label("onboarding.review.holder", { role: roleName(role), who: rows.filter((r) => r.role === role).map((r) => who(r.account)).join(", ") }),
  );
  return lines.join(". ") + ".";
}

/** One row of the signatory card: the role, and who holds it in words. */
export interface HolderRow {
  readonly label: Label;
  readonly value: string;
}

/**
 * The signatory card rows: one row "Financial and legal signatory" when
 * one person holds both roles, else one row per role. A holder reads as
 * "You", the name, or "A team member"; never an account or a handle.
 */
export function holderRows(rows: readonly SignatoryRow[], admins: readonly AdminRow[], names: Names): HolderRow[] {
  const who = (account: string): Label => personName(account, admins, names, "member", true);
  const holders = [...new Set(rows.map((r) => r.account))];
  const only = holders.length === 1 && missingSignatories(rows).length === 0 ? holders[0] : undefined;
  if (only !== undefined) return [{ label: t.label("onboarding.review.both_roles_label"), value: who(only) }];
  return SIGNATORY_ROLES.map((role) => {
    const held = rows.filter((r) => r.role === role).map((r) => who(r.account));
    return { label: roleName(role), value: held.length === 0 ? t.label("onboarding.review.no_holder") : held.join(", ") };
  });
}

/**
 * The signatory card of an active organisation: rows like the saved
 * details, with one Change button on the right that shows the tools to
 * grant or end a role below. `open` keeps the tools open across a redraw.
 */
function holderCard(
  alert: HTMLElement,
  admins: readonly AdminRow[],
  holders: readonly SignatoryRow[],
  names: Names,
  open: { value: boolean },
  reload: () => Promise<void>,
): HTMLElement[] {
  const tools = signatorySection(alert, admins, holders, reload, false, names);
  tools.hidden = !open.value;
  const toggle = h("button", {
    type: "button", id: "signatory-tools", class: "review-toggle",
    "aria-expanded": String(open.value), "aria-controls": tools.id,
  }, [t.label("onboarding.review.change")]);
  toggle.setAttribute("aria-label", t.label("onboarding.review.signatories_change"));
  toggle.addEventListener("click", () => {
    open.value = !open.value;
    tools.hidden = !open.value;
    toggle.setAttribute("aria-expanded", String(open.value));
  });
  const rows = holderRows(holders, admins, names).map((r, i) => h("div", {}, [
    h("dt", {}, [r.label]),
    h("dd", {}, [r.value]),
    h("dd", { class: "review-saved-change" }, i === 0 ? [toggle] : []),
  ]));
  return [h("dl", { id: "summary-signatories", class: "review-saved" }, rows), tools];
}

/**
 * The signatory row: the holders in words and a Change button that shows
 * the tools to grant or end a role below it. `open` keeps the tools open
 * across a redraw.
 */
function signatoryRow(
  alert: HTMLElement,
  admins: readonly AdminRow[],
  holders: readonly SignatoryRow[],
  names: Names,
  open: { value: boolean },
  reload: () => Promise<void>,
): HTMLElement[] {
  const tools = signatorySection(alert, admins, holders, reload, false, names);
  tools.hidden = !open.value;
  const toggle = h("button", {
    type: "button", id: "signatory-tools", class: "review-toggle",
    "aria-expanded": String(open.value), "aria-controls": tools.id,
  }, [t.label("onboarding.review.signatories_change")]);
  toggle.addEventListener("click", () => {
    open.value = !open.value;
    tools.hidden = !open.value;
    toggle.setAttribute("aria-expanded", String(open.value));
  });
  return [h("p", { id: "summary-signatories", class: "review-holders" }, [holdersLine(holders, admins, names), " ", toggle]), tools];
}

/** `card`, marked as the signatory card of an active organisation. */
function signatoriesCard(card: HTMLElement): HTMLElement {
  card.classList.add("review-signatories");
  return card;
}

/** A kit section that keeps the bordered look of the setup pages. */
function portalCard(id: string | undefined, titleId: string, title: string, body: readonly HTMLElement[]): HTMLElement {
  const card = section({ ...(id === undefined ? {} : { id }), titleId, title, body });
  card.classList.add("portal-card");
  return card;
}

/** The setup steps of an active organisation, as a quiet read-only list: every step was validated to activate. */
function stepsDone(): HTMLElement {
  const done = (): HTMLElement => badge({ tone: "success", text: t.label("onboarding.stage.status.done") });
  return portalCard("onboarding-steps", "onboarding-steps-title", t.label("onboarding.nav"), [
    h("ol", { class: "onboarding-rows" }, STAGES.map((stage) => quietRow(t.label(`onboarding.stage.${stage}`), done(), { "data-stage": stage, "data-status": "done" }))),
  ]);
}

/** The done state of an active organisation: who requested and who approved it, and the way on. */
function doneSection(view: ActivationView, admins: readonly AdminRow[], names: Names, complete: HTMLElement, outcome: HTMLElement): HTMLElement {
  const parts: HTMLElement[] = [
    // One line: who requested activation and who approved it, by name.
    h("p", { id: "activation-state", "data-state": view.state }, [stateText(view, admins, names, true)]),
  ];
  if (view.completed) {
    parts.push(button({ kind: "link", href: "/app/", label: t.label("onboarding.review.home"), variant: "primary" }));
  } else {
    parts.push(h("p", { id: "activation-done" }, [t.label("onboarding.checklist.active_incomplete")]));
    complete.removeAttribute("disabled");
    parts.push(complete);
  }
  parts.push(outcome);
  const done = section({ id: "activation", titleId: "activation-title", title: t.label("onboarding.summary.active_title"), body: parts });
  done.classList.add("review-done", "review-action");
  return done;
}

/** Cache a successful read for this draw. A failed section can retry independently. */
function share<T>(load: () => Promise<Read<T>>): () => Promise<Read<T>> {
  let reading: Promise<Read<T>> | null = null;
  return () => {
    reading ??= load().then((result) => {
      if ("error" in result) reading = null;
      return result;
    }, (error: unknown) => {
      reading = null;
      throw error;
    });
    return reading;
  };
}

/** Reads used only by the checklist keep successful values when another read needs a retry. */
function cached<T>(load: (why: HTMLElement) => Promise<T | null>): (why: HTMLElement) => Promise<T | null> {
  let value: T | null = null;
  return async (why) => value ??= await load(why);
}

function startReads() {
  const activation = cached(loadActivation);
  const steps = share(readSteps);
  return {
    steps: async (why: HTMLElement) => {
      const result = await steps();
      if ("value" in result) return result.value;
      report(why, result.error);
      return null;
    },
    // One vault-charged read per view, shared with the other setup pages (H-07).
    admins: cached(async (why) => {
      const o = await adminList();
      if (o.kind !== "done") {
        if (o.kind === "refused" && o.rule === "H-07") why.textContent = t.label("onboarding.read.limited");
        else report(why, o);
        return null;
      }
      return readAdmins(o.body);
    }),
    signatories: cached(loadSignatories),
    activation,
    // One member read per view, for the display names (SA-11). The cell
    // refuses it until activation, so before that the page reads none
    // and uses the plain fallbacks, as it does when the read fails.
    names: cached(async (why) => (await activation(why))?.state === "active" ? memberNames() : new Map()),
  };
}

/**
 * The page. With `complete`, the organisation is active and the page is
 * the complete page: "Onboarding complete", the done state, the steps as
 * a quiet list, the signatories and the saved details.
 */
export function mount(signal?: AbortSignal, complete = false): void {
  const leave = signal ?? new AbortController().signal;
  const { main, alert } = frame({ title: t.label(complete ? "onboarding.summary.complete_title" : "onboarding.stage.review"), alertId: "onboarding-error" });
  main.classList.add("review-page");
  const intro = h("p", { class: "portal-intro" }, [t.label("onboarding.stage.intro.review")]);
  const checklistBox = h("div", { id: "checklist-box" });
  const savedBox = h("div", { id: "saved-box" });
  const back = h("a", { href: questionPath("legal"), id: "onboarding-back", class: "question-back" }, [t.label("onboarding.back")]);
  // The complete page has no question to go back to.
  main.append(intro, checklistBox, savedBox, ...(complete ? [] : [back]));
  // Kept across redraws, so a person sees the result of their own click.
  const outcome = h("p", { id: "onboarding-complete-outcome", role: "status", class: "fstp-status" });
  const completeButton = button({
    kind: "action",
    id: "onboarding-complete",
    label: t.label("onboarding.summary.complete"),
    variant: "primary",
    onFailure: () => report(alert, { kind: "failed", reason: "network" }),
    onPress: async () => {
      hush(alert);
      outcome.removeAttribute("data-outcome");
      outcome.textContent = "";
      // Completion is recorded first: completing never activates (SoD-18).
      const o = await call("tenant.complete", [], {}, anyObject);
      if (report(alert, o)) return;
      outcome.setAttribute("data-outcome", "completed");
      outcome.textContent = t.label("onboarding.summary.completed");
      await draw();
    },
  });

  const words = sectionWords();
  const toolsOpen = { value: false };
  const markReady = (part: HTMLElement): void => {
    part.setAttribute("data-loaded", "true");
    if (savedBox.hasAttribute("data-loaded") && checklistBox.hasAttribute("data-loaded")) main.setAttribute("data-ready", "true");
  };
  const draw = async (): Promise<void> => {
    main.removeAttribute("data-ready");
    savedBox.removeAttribute("data-loaded");
    checklistBox.removeAttribute("data-loaded");
    const reads = startReads();
    await Promise.all([
      loadSection(savedBox, {
        signal: leave, words, lines: 4,
        load: async (why) => {
          const [steps, legal] = await Promise.all([reads.steps(why), legalRead()]);
          return steps === null ? null : { steps, legal };
        },
        render: ({ steps, legal }) => {
          markReady(savedBox);
          // The saved details, with a way back to each question.
          const values = (step: "organisation" | "domains_and_email" | "inference", key: string): string => {
            const v = steps.get(step)?.values?.[key];
            return typeof v === "string" ? v : "";
          };
          const details: Detail[] = [
            { label: t.label("onboarding.review.legal_name"), value: legal?.["legal_name"] ?? "", question: "name" },
            { label: t.label("onboarding.review.address"), value: legal?.["address"] ?? "", question: "address" },
            { label: t.label("onboarding.review.data_protection_contact"), value: values("organisation", "data_protection_contact"), question: "privacy" },
            { label: t.label("onboarding.review.sending_domain"), value: values("domains_and_email", "sending_domain"), question: "domain" },
            { label: t.label("onboarding.review.primary"), value: values("inference", "primary"), question: "model" },
          ];
          const saved = details.filter((d) => d.value !== "").map((d) => h("div", {}, [
            h("dt", {}, [d.label]),
            h("dd", {}, [d.value]),
            h("dd", { class: "review-saved-change" }, [h("a", { href: complete ? `${questionPath(d.question)}?${CHANGE_PARAM}=1` : questionPath(d.question), class: "review-change", "aria-label": t.label("onboarding.review.change_named", { what: d.label }) }, [t.label("onboarding.review.change")])]),
          ]));
          return saved.length === 0 ? [] : [portalCard(undefined, "review-saved-title", t.label("onboarding.stage.review_settings"), [
            h("dl", { class: "review-saved" }, saved),
          ])];
        },
      }),
      loadSection(checklistBox, {
        signal: leave, words, lines: 6,
        load: async (why) => {
          const [steps, admins, rows, view, names] = await Promise.all([
            reads.steps(why), reads.admins(why), reads.signatories(why), reads.activation(why), reads.names(why),
          ]);
          return steps === null || admins === null || rows === null || view === null || names === null
            ? null
            : { steps, admins, rows, view, names };
        },
        render: ({ steps, admins, rows: holders, view, names }) => {
          if (view.state === "active") {
            // The done state first: the checklist and the setup wording no longer apply.
            intro.hidden = true;
            back.remove();
            const heading = main.querySelector("h1");
            if (heading !== null) heading.textContent = t.label("onboarding.summary.complete_title");
            // Later changes to the organisation live under its settings: a quiet line at the end.
            if (document.getElementById("activation-settings") === null) {
              main.append(h("p", { id: "activation-settings", class: "review-settings" }, [
                t.label("onboarding.complete.settings_lead"), " ",
                h("a", { href: "/app/#home-org" }, [t.label("onboarding.complete.settings")]),
              ]));
            }
            markReady(checklistBox);
            return [
              doneSection(view, admins, names, completeButton, outcome),
              stepsDone(),
              signatoriesCard(portalCard("review-needs", "review-signatories-title", t.label("onboarding.signatory.title"),
                holderCard(alert, admins, holders, names, toolsOpen, draw))),
            ];
          }
          intro.hidden = false;
          const statuses = statusesOf(steps);
          const { rows } = checklist({ admins, signatories: holders, statuses, activation: view });
          const passed = (need: Need): boolean => rows.some((r) => r.item === need && r.done);
          // Completion needs the details and both identities (SoD-07); activation also needs the signatories.
          const ready = passed("steps") && passed("verified");
          const invited = admins.length > 1;

          // The checklist: one row per need, a pill, and the way forward when it is not met.
          const items = NEEDS.map((need) => {
            const ok = passed(need);
            const li = h("li", { "data-item": need, "data-done": String(ok) }, [
              h("div", { class: "review-need" }, [
                h("span", {}, [t.label(`onboarding.review.need.${need}`)]),
                badge({ tone: ok ? "success" : "neutral", text: t.label(ok ? "onboarding.checklist.done" : "onboarding.checklist.todo") }),
              ]),
            ]);
            if (!ok && need === "steps") {
              const resume = resumeAt(statuses, invited);
              if (resume !== null) li.append(h("a", { href: questionPath(resume) }, [t.label("onboarding.review.continue_setup")]));
            }
            if (!ok && need === "second_admin") {
              li.append(h("p", { class: "question-note" }, [t.label("onboarding.review.invite_first")]));
              li.append(h("a", { href: questionPath("invite") }, [t.label("onboarding.review.invite")]));
            }
            if (!ok && need === "verified") {
              li.append(h("p", { class: "question-note" }, [t.label("onboarding.review.verify_wait")]));
              const refs = references(admins, alert);
              if (refs !== null) li.append(refs);
            }
            if (need === "signatories") li.append(...signatoryRow(alert, admins, holders, names, toolsOpen, draw));
            return li;
          });

          // The one action the state allows: complete first, then request.
          const action = activationSection(alert, admins, view, holders, ready, draw, names);
          action.classList.add("review-action");
          if (!view.completed) {
            completeButton.toggleAttribute("disabled", !ready);
            const before = action.querySelector("#activation-request, #activation-approve, #activation-outcome");
            action.insertBefore(completeButton, before);
          }
          action.append(outcome);
          markReady(checklistBox);
          return [
            portalCard("review-needs", "review-needs-title", t.label("onboarding.review.needs_title"), [
              h("ul", { id: "activation-checklist" }, items),
            ]),
            action,
          ];
        },
      }),
    ]);
  };
  void draw();
}
