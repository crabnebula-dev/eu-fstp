// What the onboarding pages share: their paths, the step statuses and
// the step navigation `#onboarding-steps`.

import { type Child, h, safeUrl } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { call, report } from "../../creator/ops.js";
import { labelOr, t } from "../i18n.js";
import {
  ONBOARDING_STEPS,
  openableSteps,
  progressOf,
  readStep,
  type AdminRow,
  type OnboardingStep,
  type StepStatus,
  type StepView,
} from "../model.js";
import { callout, linkButton, progressBar, stepper, type StepState, type StepperItem } from "../../ui/kit.js";
import type { SectionWords } from "../../ui/section.js";

/** The page paths of onboarding (e2e contract `APP`, interim beyond the step pages). */
export const PATHS = {
  step: (s: string): string => `/app/admin/onboarding/${s}`,
  summary: "/app/admin/onboarding/summary",
  identity: "/app/me/identity",
  setting: (p: string): string => `/app/admin/settings/${p}`,
} as const;

/** The name of onboarding step `s`. */
export function stepName(s: string): Label {
  return labelOr(`onboarding.step.${s}`, () => t.label("onboarding.step.unnamed"));
}

/** The text of status `s`. */
export function statusText(s: StepStatus | undefined): Label {
  switch (s) {
    case "locked":
      return t.label("onboarding.status.locked");
    case "open":
      return t.label("onboarding.status.open");
    case "saved":
      return t.label("onboarding.status.saved");
    case "validated":
      return t.label("onboarding.status.validated");
    case "skipped":
      return t.label("onboarding.status.skipped");
    case "unavailable":
      return t.label("onboarding.status.unavailable");
    case undefined:
      return t.label("onboarding.status.unknown");
  }
}

/** A same-origin link with visible text. */
export function link(path: string, text: Label, attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  const href = safeUrl(path);
  return href === null ? h("span", attrs, [text]) : h("a", { ...attrs, href }, [text]);
}

/**
 * The pointer to the second admin's invitation on a step page, while the
 * organisation has fewer than two tenant admins (SoD-07). The summary
 * holds the invitation form whatever state the steps are in, while the
 * Administrators step opens only after every earlier step validates. So
 * every step page points there, except an open Administrators step,
 * which holds a form of its own. `admins` null (a read that failed)
 * shows nothing: the pointer is a help, and the summary still shows
 * the form.
 */
export function secondAdminHint(admins: readonly AdminRow[] | null, ownForm: boolean): HTMLElement | null {
  if (admins === null || admins.length >= 2 || ownForm) return null;
  return callout(
    "info",
    [
      h("p", { class: "ui-callout__title" }, [t.label("onboarding.second_admin.title")]),
      h("p", {}, [t.label("onboarding.second_admin.text")]),
      linkButton(PATHS.summary, t.label("onboarding.second_admin.go"), "secondary", { id: "onboarding-second-admin-go" }),
    ],
    { id: "onboarding-second-admin" },
  );
}

/** Every step as the server answers it, or null when a read failed, shown in `alert`. */
export async function loadSteps(alert: HTMLElement): Promise<Map<OnboardingStep, StepView> | null> {
  const outcomes = await Promise.all(
    ONBOARDING_STEPS.map((s) => call("tenant.get_step", [s], undefined, (v) => readStep(v)?.step === s)),
  );
  const out = new Map<OnboardingStep, StepView>();
  for (const o of outcomes) {
    if (report(alert, o) || o.kind !== "done") return null;
    const v = readStep(o.body);
    if (v === null) return null;
    out.set(v.step, v);
  }
  return out;
}

/** The status of each step, by name. */
export function statusesOf(steps: ReadonlyMap<OnboardingStep, StepView>): Record<string, StepStatus> {
  const out: Record<string, StepStatus> = {};
  for (const [s, v] of steps) out[s] = v.status;
  return out;
}

/** How a step's status shows in the stepper. */
export function stepState(s: StepStatus | undefined): StepState {
  switch (s) {
    case "validated":
    case "skipped":
      return "done";
    case "saved":
      return "attention";
    case "open":
      return "todo";
    case "locked":
    case "unavailable":
    case undefined:
      return "locked";
  }
}

/**
 * The step navigation, a stepper: one `li[data-step][data-status]` per
 * step, in the order of the spec table, then the summary. A step that
 * cannot be opened yet holds no link. Before the statuses are read
 * (`statuses` null) no step is a link and none has `data-status`.
 */
export function stepNav(current: string, statuses: Readonly<Record<string, StepStatus>> | null): HTMLElement {
  const open = new Set<string>(statuses === null ? [] : openableSteps(statuses));
  const items = ONBOARDING_STEPS.map((s): StepperItem => {
    const status = statuses === null ? undefined : statuses[s];
    return {
      key: s,
      name: stepName(s),
      status: statusText(status),
      state: stepState(status),
      href: open.has(s) ? PATHS.step(s) : null,
      current: s === current,
      attrs: status === undefined ? {} : { "data-status": status },
    };
  });
  // The summary is the last stop: a step-like row with its own mark and
  // a line that says what happens there, so it never reads as loose text.
  const summaryAttrs: Record<string, string> = { class: "ui-step__body", href: PATHS.summary };
  if (current === "summary") summaryAttrs["aria-current"] = "page";
  const href = safeUrl(PATHS.summary);
  const body: Child[] = [
    h("span", { class: ["ui-step__mark", "ui-step__mark--summary"].join(" "), "aria-hidden": "true" }, ["≡"]),
    h("span", { class: "ui-step__text" }, [
      h("span", { class: "ui-step__name" }, [t.label("onboarding.summary.title")]),
      h("span", { class: "fstp-visually-hidden" }, [": "]),
      h("span", { class: "ui-step__status" }, [t.label("onboarding.summary.step_hint")]),
    ]),
  ];
  if (href === null) delete summaryAttrs["href"];
  else summaryAttrs["href"] = href;
  const liClass = ["ui-step", "ui-stepper__extra", ...(current === "summary" ? ["ui-step--current"] : [])].join(" ");
  const summary = h("li", { class: liClass }, [
    h(href === null ? "span" : "a", summaryAttrs, body),
  ]);
  return stepper(items, { id: "onboarding-steps", label: t.label("onboarding.nav"), extra: [summary] });
}

/** The progress bar of onboarding, or a placeholder before the statuses are read. */
export function progressBox(statuses: Readonly<Record<string, StepStatus>> | null): HTMLElement {
  if (statuses === null) return h("div", { id: "onboarding-progress", class: "ui-progress" });
  const { done, total } = progressOf(statuses);
  return progressBar(done, total, t.label("onboarding.progress", { done: String(done), total: String(total) }), "onboarding-progress");
}

/** The words of a part of a page that loads on its own (`ui/section.ts`). */
export function sectionWords(): SectionWords {
  return { failed: t.label("onboarding.section.failed"), retry: t.label("onboarding.section.retry") };
}
