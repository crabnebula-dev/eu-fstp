// What the onboarding pages share: their paths, the step statuses and
// the step navigation `#onboarding-steps`.

import { h, safeUrl } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { call, report, type Outcome } from "../../creator/ops.js";
import { labelOr, t } from "../i18n.js";
import {
  ONBOARDING_STEPS,
  progressOf,
  readStep,
  type AdminRow,
  type OnboardingStep,
  type StepStatus,
  type StepView,
} from "../model.js";
import { progressBar } from "../../ui/kit.js";
import { badge } from "../../ui/feedback.js";
import { button } from "../../ui/button.js";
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

/** Link to the invitation when the step already lists administrators and has no invitation form. */
export function secondAdminHint(admins: readonly AdminRow[] | null, ownForm: boolean): HTMLElement | null {
  if (admins === null || admins.length >= 2 || ownForm) return null;
  return h("p", { id: "onboarding-second-admin" }, [
    t.label("onboarding.second_admin.text"), " ",
    link(PATHS.summary, t.label("onboarding.second_admin.go"), { id: "onboarding-second-admin-go" }),
  ]);
}

/** Announce a sent invitation to the page and its host shell. */
export function showInvitation(status: HTMLElement, email: string): void {
  status.textContent = t.label("onboarding.admin.invited", { email });
  status.dispatchEvent(new CustomEvent("fstp-invitation-sent", { bubbles: true, detail: email }));
}

/** The only administrator on an admin-only page is the signed-in person. */
export function adminLabel(account: string, admins: readonly AdminRow[], names: ReadonlyMap<string, string> = new Map()): Label {
  const admin = admins.find((a) => a.account === account);
  if (admin !== undefined && (admin.current || admins.length === 1)) return t.label("onboarding.admin.your_account");
  // R-NF-04: a display name where the page read one, never the
  // pseudonymous handle or the account number.
  const name = names.get(account);
  if (name !== undefined) return t.label("onboarding.person.name", { name });
  if (admin !== undefined) return t.label("onboarding.admin.number", { n: String(admins.indexOf(admin) + 1) });
  return t.label("onboarding.signatory.holder");
}

/** The identity check returned for an administrator. */
export function verificationLabel(admin: AdminRow): Label {
  return t.label(admin.verified ? "onboarding.admin.verified" : "onboarding.admin.unverified");
}

/** A decoded onboarding read or its original failure, ready to display in each consuming section. */
export type Read<T> = { value: T } | { error: Exclude<Outcome, { kind: "done" }> };

export async function readSteps(): Promise<Read<Map<OnboardingStep, StepView>>> {
  const outcomes = await Promise.all(
    ONBOARDING_STEPS.map((s) => call("tenant.get_step", [s], undefined, (v) => readStep(v)?.step === s)),
  );
  const out = new Map<OnboardingStep, StepView>();
  for (const o of outcomes) {
    if (o.kind !== "done") return { error: o };
    const v = readStep(o.body);
    if (v === null) return { error: { kind: "failed", reason: "invalid_response" } };
    out.set(v.step, v);
  }
  return { value: out };
}

/** Every step as the server answers it, or null with the reason in the alert. */
export async function loadSteps(alert: HTMLElement): Promise<Map<OnboardingStep, StepView> | null> {
  const result = await readSteps();
  if ("value" in result) return result.value;
  report(alert, result.error);
  return null;
}

/** The status of each step, by name. */
export function statusesOf(steps: ReadonlyMap<OnboardingStep, StepView>): Record<string, StepStatus> {
  const out: Record<string, StepStatus> = {};
  for (const [s, v] of steps) out[s] = v.status;
  return out;
}

/** Every step links to its form or the explanation of its prerequisite. */
export function setupIndex(statuses: Readonly<Record<string, StepStatus>>): HTMLElement {
  const rows = ONBOARDING_STEPS.map((step) => {
    const status = statuses[step];
    const done = status === "validated" || status === "skipped";
    const tone = done ? "success" : status === "open" ? "info" : status === "saved" ? "warning" : "neutral";
    const link = h("a", { href: PATHS.step(step) }, [
      h("span", {}, [stepName(step)]), badge({ tone, text: statusText(status) }),
    ]);
    return h("li", { "data-step": step, "data-status": status ?? "unknown" }, [link]);
  });
  return h("section", { class: ["setup-index", "portal-card"].join(" ") }, [
    h("h2", { id: "setup-index-title" }, [t.label("onboarding.nav")]),
    progressBox(statuses),
    h("nav", { id: "onboarding-steps", "aria-labelledby": "setup-index-title" }, [h("ol", {}, rows)]),
  ]);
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

/**
 * A read that failed, as one calm line with Try again in place of the
 * content. The page alert stays for refusals of what the person did, so a
 * failed read never shows a red banner and a failed card at once. The
 * H-07 limit on identity checks says when to try again.
 */
export function failedRead(container: HTMLElement, error: Outcome, retry: () => Promise<void>): void {
  const line = h("p", { class: "read-failed__text" });
  if (error.kind === "refused" && error.rule === "H-07") line.textContent = t.label("onboarding.read.limited");
  else report(line, error);
  const again = button({
    kind: "action",
    label: t.label("onboarding.section.retry"),
    variant: "secondary",
    data: { "data-retry": "true" },
    onPress: retry,
    onFailure: () => {
      line.textContent = t.label("onboarding.section.failed");
    },
  });
  container.replaceChildren(h("div", { class: "read-failed", role: "status", "data-load-failed": "true" }, [line, again]));
}
