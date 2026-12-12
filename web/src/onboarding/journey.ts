// The overview's stages group the questions. Each stage opens at its first
// question; the visible stages preserve the ledger's step order.
import { passes, type OnboardingStep, type StepView } from "./model.js";
import { questionPath, type Question } from "./questions.js";

export const STAGES = ["invite", "organisation", "email", "platform", "team", "review"] as const;
export type Stage = (typeof STAGES)[number];
export const STAGE_STEPS: Readonly<Record<Stage, readonly OnboardingStep[]>> = {
  invite: [], organisation: ["organisation", "agreements", "branding"], email: ["domains_and_email"],
  platform: ["identity", "inference", "payments", "channels"], team: ["administrators"], review: [],
};
/** The first question of each stage; the review stage has its own page. */
const STAGE_FIRST: Readonly<Record<Exclude<Stage, "review">, Question>> = {
  invite: "invite", organisation: "name", email: "domain", platform: "identity", team: "financial",
};
export function isStage(value: string): value is Stage {
  return STAGES.some((stage) => stage === value);
}
export function stagePath(stage: Stage): string {
  return "/app/admin/onboarding/stages/" + stage;
}
/** Where a stage opens: its first question, or the review page. */
export function stageEntry(stage: Stage): string {
  return stage === "review" ? stagePath("review") : questionPath(STAGE_FIRST[stage]);
}
export function stageDone(stage: Stage, steps: ReadonlyMap<OnboardingStep, StepView>, invited: boolean, requested: boolean): boolean {
  if (stage === "invite") return invited;
  if (stage === "review") return requested;
  return STAGE_STEPS[stage].every((step) => passes(steps.get(step)?.status));
}
