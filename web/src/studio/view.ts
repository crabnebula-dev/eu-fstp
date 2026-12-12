// The parts of the Planning Studio pages, "Programme editor" and
// "Approval and publication" (`SPEC/12-journey-ui.md` section 8.2;
// `docs/design/05-programme-staff-studio.md`; the `planning-studio` and
// `seal-ceremony` prototypes).
//
// Each builder takes what a server read gave and makes no request, so
// the Node tests can build it. The pages in `pages.ts` read and call.
//
// - The overview step list `#creator-steps` groups the 11 creator steps
//   under five plain headings. One `li[data-step][data-condition]` per
//   step, with a status pill. A locked step holds no link, is not
//   focusable and carries `data-locked="true"`. One line under the list
//   says what the locked steps wait for.
// - `#studio-continue` resumes at the first open step not validated yet.
// - `#creator-step-next` is a link only when the current step validated.

import { nameWords } from "../ui/format.js";
import { h, safeUrl } from "../core/dom.js";
import type { Label } from "../core/i18n.js";
import { fieldLabel } from "../creator/editor.js";
import { labelOr, t } from "../creator/i18n.js";
import { activationGate, type ProposalRow, type Report } from "../creator/model.js";
import type { MyRoles } from "../home/model.js";
import { emptyItem, emptyState } from "../ui/feedback.js";
import {
  STUDIOS,
  awaitingConfirmation,
  mayApproveCalls,
  returnsCallToDraft,
  type CallRow,
  type StepId,
  type StepState,
} from "./model.js";
import { section } from "../ui/layout.js";
import { stepper, type StepperItem } from "../ui/kit.js";

/** The words of a call state, or the state as a plain phrase when the catalogue has none (R-NF-04). */
export function callStateWords(state: string): string {
  return labelOr(`studio.calls.state.${state}`, () => nameWords(state).toLowerCase() as Label);
}

/** The page paths of the studio. */
export const STUDIO_PATHS = {
  overview: (p: string): string => `/app/programmes/${p}/studio`,
  approval: (p: string): string => `/app/programmes/${p}/studio/approval`,
  guide: (p: string): string => `/app/programmes/${p}/studio/guide`,
  knockOuts: (p: string): string => `/app/programmes/${p}/studio/knock-outs`,
  // SA-12: the "Create a programme" progress page, linked from the editor.
  setupProgress: (p: string): string => `/app/programmes/${p}/setup/progress`,
} as const;

/** The creator step page of `step` (`creator/pages/common.ts` `PATHS.step`). */
function stepPath(p: string, step: string): string {
  return `/app/programmes/${p}/creator/${step}`;
}

/** The import review of `p` (`creator/pages/common.ts` `PATHS.imports`). */
function importsPath(p: string): string {
  return `/app/programmes/${p}/creator/imports`;
}

/** A same-origin link with visible text. */
function link(path: string, text: Label, attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  const href = safeUrl(path);
  return href === null ? h("span", attrs, [text]) : h("a", { ...attrs, href }, [text]);
}

/** The name of creator step `id`. */
function stepName(id: string): Label {
  return labelOr(`creator.step.${id}`, () => t.label("creator.step.unnamed"));
}

/** One step of the overview for the kit stepper: its number, its name and its status in words. */
function stepItem(p: string, s: StepState): StepperItem {
  const attrs: Record<string, string> = { "data-condition": s.condition };
  // A locked step holds no link and is not focusable. Why it is locked is
  // said once, under the list (`lockedNote`).
  if (!s.open) attrs["data-locked"] = "true";
  return {
    key: s.id,
    number: s.number,
    name: stepName(s.id),
    status: s.open ? t.label(`studio.status.${s.condition}`) : t.label("studio.status.locked"),
    state: !s.open ? "locked" : s.condition === "valid" ? "done" : s.condition === "warnings" || s.condition === "failures" ? "attention" : "todo",
    href: s.open ? stepPath(p, s.id) : null,
    current: false,
    attrs,
  };
}

/**
 * The one line that says why the later steps are locked: they open once
 * the first step with failures validates, or once the report can be read.
 * Null when no step is locked.
 */
export function lockedNote(states: readonly StepState[]): HTMLElement | null {
  const locked = states.find((x) => !x.open);
  if (locked === undefined) return null;
  const blocker = states.find((x) => x.id === locked.waitsFor);
  const text =
    blocker === undefined || blocker.condition === "unknown"
      ? t.label("studio.locked.report")
      : t.label("studio.locked.until", { n: String(blocker.number), name: stepName(blocker.id) });
  return h("p", { class: "fstp-hint studio-locked", "data-note": "locked" }, [text]);
}

/**
 * The step a person continues with: the first open step that has not
 * validated yet, else the last open step. Null without any open step.
 */
export function resumeStep(states: readonly StepState[]): StepState | null {
  const open = states.filter((x) => x.open);
  return open.find((x) => x.condition !== "valid") ?? open[open.length - 1] ?? null;
}

/** Whether every step is open and validated: the draft has nothing left to fill in. */
export function allStepsDone(states: readonly StepState[]): boolean {
  return states.length > 0 && states.every((x) => x.open && x.condition === "valid");
}

/**
 * The one primary of the overview, `#studio-continue`, to the step to
 * resume. With every step done it leads to the last step to review the
 * programme, instead of naming a step to continue with.
 */
export function continueControl(p: string, states: readonly StepState[]): HTMLElement | null {
  const next = resumeStep(states);
  if (next === null) return null;
  const label = allStepsDone(states) ? t.label("studio.review_all") : t.label("studio.continue", { n: String(next.number), name: stepName(next.id) });
  return link(stepPath(p, next.id), label, {
    id: "studio-continue",
    class: "fstp-primary fstp-button-link",
  });
}

/**
 * The step list of the overview, `nav#creator-steps` "Set-up steps": the
 * steps under five plain headings, each with a status pill, and one line
 * that says why the later steps are locked.
 */
export function studioNav(p: string, states: readonly StepState[]): HTMLElement {
  const note = lockedNote(states);
  return stepper(states.map((s) => stepItem(p, s)), {
    id: "creator-steps",
    label: t.label("creator.steps.nav"),
    groups: STUDIOS.map((g) => ({ title: t.label(`studio.group.${g.id}`), keys: g.steps, attrs: { "data-studio": g.id } })),
    ...(note === null ? {} : { note }),
  });
}

/**
 * The way to the step after `step`: the link `#creator-step-next` once
 * the report says `step` validated, else a line that says it is locked.
 */
export function nextControl(p: string, step: StepId, states: readonly StepState[]): HTMLElement {
  const i = states.findIndex((s) => s.id === step);
  const next = i < 0 ? undefined : states[i + 1];
  if (next === undefined) return h("span", {});
  if (next.open) return link(stepPath(p, next.id), t.label("creator.step.next"), { id: "creator-step-next" });
  return h("span", { class: "fstp-hint", "data-locked": "true" }, [t.label("studio.next_locked")]);
}

/** The line a step page shows when it was opened before an earlier step validated. */
export function notOpenNote(): HTMLElement {
  return h("p", { class: "fstp-note", role: "status", "data-note": "not-open" }, [t.label("studio.not_open")]);
}

/**
 * The note an editor of `key` carries before the save (R-PC-03 NOTE):
 * once the programme is active, an edit of the call text, P-01 or P-09
 * returns each approved call to DRAFT. Null for any other field, and on
 * a programme not yet active, which has no call.
 */
export function afterApprovalNote(key: string, status: "draft" | "active"): HTMLElement | null {
  if (status !== "active" || !returnsCallToDraft(key)) return null;
  // I-96: the formal name of the state the calls return to, hidden until the Voyage line is on.
  return h("p", { class: "fstp-note", "data-note": "returns-to-draft" }, [t.label("studio.after_approval"), " ", h("span", { class: "state-name" }, ["(DRAFT)"])]);
}

/** The I-12 note of a step page of an active programme. */
export function frozenNote(): HTMLElement {
  return h("p", { class: "fstp-note", "data-note": "frozen" }, [t.label("studio.frozen")]);
}

/** The programme status of the draft read, as a word. */
export function programmeStatus(status: "draft" | "requested" | "active"): Label {
  return t.label(`studio.programme.${status}`);
}

/** What the final report allows (I-66): `unknown` when no report was read. */
export type Gate = "failures" | "warnings" | "clean" | "unknown";

/** The gate of `report`: failures block, then unacknowledged warnings. */
export function gateOf(report: Report | null): Gate {
  if (report === null) return "unknown";
  const g = activationGate(report.results);
  return g.failures > 0 ? "failures" : g.unacknowledged > 0 ? "warnings" : "clean";
}

/** The line that says what the final report allows, with its counts. */
export function gateLine(report: Report | null): HTMLElement {
  if (report === null) return h("p", {}, [t.label("studio.activation.unknown")]);
  const g = activationGate(report.results);
  return h("p", { "data-gate": gateOf(report) }, [
    g.failures > 0
      ? t.label("studio.activation.failures", { n: String(g.failures) })
      : g.unacknowledged > 0
        ? t.label("studio.activation.warnings", { n: String(g.unacknowledged) })
        : t.label("studio.activation.clean"),
  ]);
}

/**
 * Step 1 of "Approval and publication", `section#seal-activation`
 * (I-66, I-67, R-PG-03). `data-gate` says what the report allows:
 * `failures` and `warnings` leave no request, `clean` links the request
 * on the review step, `unknown` means no report was read.
 */
export function activationPanel(p: string, report: Report | null, status: "draft" | "requested" | "active"): HTMLElement {
  const parts: HTMLElement[] = [h("h2", { id: "seal-activation-title" }, [t.label("studio.activation.title")])];
  let gate: Gate | "active" = "unknown";
  if (status === "active") {
    gate = "active";
    parts.push(h("p", { role: "status" }, [t.label("studio.activation.active")]));
  } else if (report === null) {
    parts.push(gateLine(null));
  } else {
    gate = gateOf(report);
    parts.push(gateLine(report));
    if (status === "requested") {
      parts.push(h("p", { role: "status" }, [t.label("studio.activation.requested")]));
    } else if (gate === "clean") {
      parts.push(
        h("p", {}, [
          link(stepPath(p, "review"), t.label("studio.activation.request_link"), { "data-action": "request-activation" }),
        ]),
      );
    } else {
      parts.push(h("p", {}, [link(stepPath(p, "review"), t.label("studio.activation.review_link"))]));
    }
  }
  if (status !== "active") parts.push(h("p", {}, [t.label("studio.activation.approver")]));
  return h("section", { id: "seal-activation", "aria-labelledby": "seal-activation-title", "data-gate": gate, "data-status": status }, parts);
}

/** The name of a call: its published title, else "Call" and its number. */
function callName(c: CallRow, name: (call: string) => string): string {
  return c.title ?? name(c.call);
}

/**
 * Step 2 of "Approval and publication", `section#seal-calls` (R-PC-02,
 * R-PC-03). Each listed call shows its state and whether the cell says
 * it is open. Only a programme manager of the programme gets the
 * approve and publish controls. `form` is the `callControls` root the
 * page wired, or null for unwired controls.
 */
export function callsPanel(
  roles: MyRoles,
  p: string,
  calls: readonly CallRow[],
  name: (call: string) => string = (c) => c,
  form: HTMLElement | null = null,
): HTMLElement {
  const items = calls.map((c) =>
    h("li", { "data-call": c.call, "data-state": c.state }, [
      t.label("studio.calls.item", {
        call: callName(c, name),
        state: callStateWords(c.state),
        open: c.open ? t.label("studio.calls.open") : t.label("studio.calls.closed"),
      }),
    ]),
  );
  if (items.length === 0) items.push(emptyItem({ icon: "megaphone", title: t.label("studio.calls.none_title"), text: t.label("studio.calls.none") }));
  const parts: HTMLElement[] = [
    h("h2", { id: "seal-calls-title" }, [t.label("studio.calls.title")]),
    h("p", {}, [t.label("studio.calls.intro")]),
    h("ul", { id: "seal-call-list" }, items),
  ];
  if (mayApproveCalls(roles, p)) {
    parts.push(h("p", {}, [t.label("studio.calls.rule")]), h("p", {}, [t.label("studio.calls.unlisted")]), form ?? callControls().root);
  } else {
    parts.push(h("p", { "data-note": "drafter" }, [t.label("studio.calls.drafter")]));
  }
  return h("section", { id: "seal-calls", "aria-labelledby": "seal-calls-title" }, parts);
}

/** The controls of a call approval: the call number, approve and publish. */
export interface CallForm {
  readonly root: HTMLElement;
  readonly number: HTMLElement;
  readonly approve: HTMLElement;
  readonly publish: HTMLElement;
  readonly status: HTMLElement;
}

/** Builds the call approval controls. */
export function callControls(): CallForm {
  const number = h("input", { id: "seal-call-number", type: "text", inputmode: "numeric", autocomplete: "off" });
  const approve = h("button", { type: "button", "data-action": "approve-call", class: "fstp-primary" }, [t.label("studio.calls.approve")]);
  const publish = h("button", { type: "button", "data-action": "publish-call" }, [t.label("studio.calls.publish")]);
  const status = h("p", { id: "seal-call-status", role: "status", class: "fstp-status" });
  const root = h("div", { id: "seal-call-form" }, [
    h("label", { for: "seal-call-number" }, [t.label("studio.calls.number")]),
    number,
    h("div", { class: "fstp-actions" }, [approve, publish]),
    status,
  ]);
  return { root, number, approve, publish, status };
}

/** The "Change after approval" section (R-PC-03 NOTE), shown before any edit. */
export function changePanel(): HTMLElement {
  const note = afterApprovalNote("call.text", "active");
  return section({ id: "seal-change", titleId: "seal-change-title", title: t.label("studio.change.title"), body: (note === null ? [] : [note]) });
}

/**
 * The imported values, `section#studio-imports` (I-65, R-PG-02): one
 * `li[data-awaiting="<field>"]` per proposal no programme manager has
 * resolved, and the link to the import review.
 */
export function importsPanel(p: string, rows: readonly ProposalRow[] | null): HTMLElement {
  const parts: HTMLElement[] = [h("h2", { id: "studio-imports-title" }, [t.label("studio.imports.title")])];
  if (rows === null) {
    parts.push(h("p", {}, [t.label("studio.imports.unavailable")]));
  } else {
    const waiting = awaitingConfirmation(rows);
    if (waiting.length === 0) {
      parts.push(emptyState({ title: t.label("studio.imports.none_title"), text: t.label("studio.imports.none") }));
    } else {
      parts.push(
        h("p", {}, [t.label("studio.imports.waiting")]),
        h(
          "ul",
          {},
          waiting.map((r) => h("li", { "data-awaiting": r.field }, [t.label("studio.imports.awaiting", { field: fieldLabel(r.field) })])),
        ),
      );
    }
    if (rows.length > 0) parts.push(h("p", {}, [link(importsPath(p), t.label("studio.imports.link"))]));
  }
  return h("section", { id: "studio-imports", "aria-labelledby": "studio-imports-title" }, parts);
}

/**
 * The calls a change affects after activation, `section#studio-impact`
 * (R-PG-04), with the I-12 rule. `calls` is the impact read, null when
 * the cell could not answer it, which is never shown as an empty list,
 * or undefined before the read.
 */
export function impactPanel(calls: readonly string[] | null | undefined, name: (call: string) => string): HTMLElement {
  const parts: HTMLElement[] = [h("h2", { id: "studio-impact-title" }, [t.label("studio.impact.title")])];
  if (calls === undefined) {
    parts.push(h("p", {}, [t.label("studio.impact.ask")]));
  } else if (calls === null) {
    parts.push(h("p", {}, [t.label("studio.impact.unavailable")]));
  } else if (calls.length === 0) {
    parts.push(h("p", {}, [t.label("studio.impact.none")]));
  } else {
    parts.push(
      h("p", {}, [t.label("studio.impact.intro")]),
      h("ul", {}, calls.map((c) => h("li", { "data-affected": c }, [name(c)]))),
    );
  }
  parts.push(h("p", {}, [t.label("studio.impact.next_call")]));
  return h(
    "section",
    {
      id: "studio-impact",
      "aria-labelledby": "studio-impact-title",
      "data-impact": calls === undefined ? "not_read" : calls === null ? "unavailable" : "listed",
    },
    parts,
  );
}
