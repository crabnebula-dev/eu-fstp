// The page routes of onboarding, the tenant settings and the identity
// page (design section 2.2 names `/app/admin/onboarding/{step}`; the
// other paths are interim readings of the e2e contract `APP`). Each
// question has its own path. The earlier stage and step paths open the
// first question they cover.

import type { PageRoute } from "../creator/routes.js";
import { isOnboardingStep, isSetting } from "./model.js";
import { mount as identity } from "./pages/identity.js";
import { mount as settings } from "./pages/settings.js";
import { navigate } from "../core/router.js";
import { isStage, stageEntry } from "./journey.js";
import { overview } from "./pages/journey.js";
import { mountQuestion } from "./pages/question.js";
import { mount as summary } from "./pages/summary.js";
import { firstQuestion, isQuestion, lockedBehind, questionPath } from "./questions.js";
import { readSteps, statusesOf } from "./pages/common.js";
import type { OnboardingStep } from "./model.js";
import { CHANGE_PARAM } from "./pages/question.js";
import { call } from "../creator/ops.js";
import { readActivation } from "./model.js";
import { frame } from "../creator/frame.js";
import { t } from "./i18n.js";
import { skeleton } from "../ui/kit.js";
import { h } from "../core/dom.js";

/** The summary path, which reads "Onboarding complete" once active. */
const SUMMARY = "/app/admin/onboarding/summary";

/** Set once a read found the organisation active: activation is final, so it is read once per document. */
let active = false;

/**
 * Whether onboarding is complete: the organisation is active. It is the
 * activation read every onboarding page already declares as its need,
 * and once it says active it is not read again. A failed read counts as
 * not complete, so the setup pages stay open and the cell still decides.
 */
async function complete(): Promise<boolean> {
  if (active) return true;
  const o = await call("tenant.get_activation", [], undefined, (v) => readActivation(v) !== null);
  active = o.kind === "done" && readActivation(o.body)?.state === "active";
  return active;
}

/** Whether the page was opened to change one saved answer from the complete page. */
function changing(): boolean {
  return new URLSearchParams(location.search).has(CHANGE_PARAM);
}

/**
 * Replaces the page that was open with a loading page while the
 * activation is read, so nothing reads the old page as the new one.
 */
function loading(): void {
  if (active) return;
  const { main } = frame({ title: t.label("onboarding.summary.title"), alertId: "onboarding-error" });
  main.append(h("div", { "aria-busy": "true" }, [skeleton(3)]));
}

/** Opens the complete page in place of a setup page once onboarding is complete, else runs `setup`. */
function unlessComplete(setup: () => void, signal?: AbortSignal): void {
  loading();
  void complete().then((done) => {
    if (signal?.aborted) return;
    if (done) navigate(SUMMARY, { replace: true });
    else setup();
  });
}

/**
 * A step link resumes the flow (R-TN-01): it opens the step's first
 * question, or the earlier step that is not done while this one is locked.
 * A failed read opens the step, and its question page reads again.
 */
async function resumeStep(s: OnboardingStep, signal?: AbortSignal): Promise<void> {
  const read = await readSteps();
  if (signal?.aborted) return;
  const behind = "error" in read ? null : lockedBehind(firstQuestion(s), statusesOf(read.value));
  navigate(questionPath(firstQuestion(behind ?? s)), { replace: true });
}

/** The routes of the onboarding pages. */
export const ONBOARDING_ROUTES: readonly PageRoute[] = [
  { name: "onboarding.index", pattern: "/app/admin/onboarding", segments: {}, mount: () => navigate(SUMMARY, { replace: true }) },
  {
    // Once active, the summary is the complete page: the done state, the
    // signatories and the saved details with their Change links.
    name: "onboarding.summary", pattern: SUMMARY, segments: {},
    mount: (_, ctx) => {
      loading();
      void complete().then((done) => {
        if (ctx?.signal?.aborted) return;
        if (done) summary(ctx?.signal, true);
        else overview(ctx?.signal);
      });
    },
  },
  {
    name: "onboarding.question", pattern: "/app/admin/onboarding/questions/{question}", segments: { question: isQuestion },
    mount: (p, ctx) => {
      const q = p["question"] ?? "";
      if (!isQuestion(q)) return;
      // A Change link of the complete page opens the question; any other
      // deep link lands on the complete page once onboarding is complete.
      if (changing()) mountQuestion(q, ctx?.signal);
      else unlessComplete(() => mountQuestion(q, ctx?.signal), ctx?.signal);
    },
  },
  {
    name: "onboarding.stage", pattern: "/app/admin/onboarding/stages/{stage}", segments: { stage: isStage },
    mount: (p, ctx) => {
      const stage = p["stage"] ?? "";
      if (!isStage(stage)) return;
      unlessComplete(() => {
        if (stage === "review") summary(ctx?.signal);
        else navigate(stageEntry(stage), { replace: true });
      }, ctx?.signal);
    },
  },
  {
    name: "onboarding.step",
    pattern: "/app/admin/onboarding/{step}",
    segments: { step: isOnboardingStep },
    mount: (p, ctx) => {
      const s = p["step"] ?? "";
      if (isOnboardingStep(s)) unlessComplete(() => void resumeStep(s, ctx?.signal), ctx?.signal);
    },
  },
  {
    name: "onboarding.setting",
    pattern: "/app/admin/settings/{param}",
    segments: { param: isSetting },
    mount: (p) => {
      const s = p["param"] ?? "";
      if (isSetting(s)) settings(s);
    },
  },
  { name: "onboarding.identity", pattern: "/app/me/identity", segments: {}, mount: () => identity() },
];
