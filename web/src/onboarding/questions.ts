// Onboarding asks one question per screen. The questions of each ledger
// step are adjacent and follow the server's step order, so a step is
// saved at the Continue of its last question and the gating stays intact.
import { passes, type OnboardingStep, type StepStatus, type VerificationStatus } from "./model.js";

/** Every screen of the flow, in order. Review and activation follow on their own page. */
export const QUESTIONS = [
  "verify", "invite", "name", "address", "privacy", "signers", "agreed", "domain", "records",
  "identity", "provider", "model", "fallbacks", "platform", "financial", "legal",
] as const;
export type Question = (typeof QUESTIONS)[number];

/** Screens that state fixed values and ask for one confirmation. */
export const FACT_SCREENS: ReadonlySet<Question> = new Set<Question>(["agreed", "identity", "platform"]);

/** The ledger step whose values a question edits, or null for identity and the invitation. */
export const STEP_OF: Readonly<Record<Question, OnboardingStep | null>> = {
  verify: null, invite: null, name: "organisation", address: "organisation", privacy: "organisation", signers: "organisation",
  agreed: "agreements", domain: "domains_and_email", records: "domains_and_email", identity: "identity",
  provider: "inference", model: "inference", fallbacks: "inference", platform: "payments",
  financial: "administrators", legal: "administrators",
};

/** The steps a question saves at its Continue, in server order. */
export const SAVES: Readonly<Partial<Record<Question, readonly OnboardingStep[]>>> = {
  signers: ["organisation"], agreed: ["agreements", "branding"], records: ["domains_and_email"],
  identity: ["identity"], fallbacks: ["inference"], platform: ["payments", "channels"], legal: ["administrators"],
};

/** Questions whose answer may stay empty. */
export const OPTIONAL: ReadonlySet<Question> = new Set<Question>(["fallbacks", "financial", "legal"]);

/** The step that owns each step's questions: Branding goes with Agreements and Channels with Payments. */
const OWNER: Readonly<Record<OnboardingStep, OnboardingStep>> = {
  organisation: "organisation", agreements: "agreements", branding: "agreements", domains_and_email: "domains_and_email",
  identity: "identity", inference: "inference", payments: "payments", channels: "payments", administrators: "administrators",
};

export const QUESTIONS_PATH = "/app/admin/onboarding/questions/";

export function isQuestion(value: string): value is Question {
  return QUESTIONS.some((q) => q === value);
}

export function questionPath(q: Question): string {
  return QUESTIONS_PATH + q;
}

/** 1-based position, for "Question n of N". */
export function position(q: Question): number {
  return QUESTIONS.indexOf(q) + 1;
}

export function previous(q: Question): Question | null {
  return QUESTIONS[QUESTIONS.indexOf(q) - 1] ?? null;
}

export function following(q: Question): Question | null {
  return QUESTIONS[QUESTIONS.indexOf(q) + 1] ?? null;
}

/** The first question that edits `step` or the step that owns it. */
export function firstQuestion(step: OnboardingStep): Question {
  const owner = OWNER[step];
  return QUESTIONS.find((q) => STEP_OF[q] === owner) ?? "legal";
}

/** The questions of the step that owns `q`, in order. */
export function siblings(q: Question): Question[] {
  const step = STEP_OF[q];
  return step === null ? [q] : QUESTIONS.filter((x) => STEP_OF[x] === step);
}

/** A step counts as done when it is validated or skipped. */
function done(statuses: Readonly<Record<string, StepStatus>>, step: OnboardingStep): boolean {
  return passes(statuses[step]);
}

/** Steps in server order, as the flow saves them. */
const ORDER: readonly OnboardingStep[] = [
  "organisation", "agreements", "branding", "domains_and_email", "identity", "inference", "payments", "channels", "administrators",
];

/** The first step that is neither validated nor skipped, or null when every step is done. */
export function firstOpenStep(statuses: Readonly<Record<string, StepStatus>>): OnboardingStep | null {
  return ORDER.find((s) => !done(statuses, s)) ?? null;
}

/**
 * Where the summary's Continue resumes: identity verification first when
 * nothing is started yet, then the invitation until one is open, then the
 * first question of the first step that is not done, then null for the
 * review page. Verification never blocks the questions: a person checks
 * the ID and that can take days, and activation is the hard stop.
 */
export function resumeAt(
  statuses: Readonly<Record<string, StepStatus>>,
  invited: boolean,
  verification: VerificationStatus | null = null,
): Question | null {
  if (verification === "unverified" && !invited && firstOpenStep(statuses) === "organisation") return "verify";
  if (!invited) return "invite";
  const step = firstOpenStep(statuses);
  return step === null ? null : firstQuestion(step);
}

/**
 * The earlier step that is not done and so keeps question `q` locked
 * (R-TN-01), or null when every step before the one of `q` is done.
 */
export function lockedBehind(q: Question, statuses: Readonly<Record<string, StepStatus>>): OnboardingStep | null {
  const step = STEP_OF[q];
  if (step === null) return null;
  const index = ORDER.indexOf(OWNER[step]);
  return ORDER.slice(0, index).find((s) => !done(statuses, s)) ?? null;
}

/**
 * The question a screen must send the person to instead of `q`, or null
 * when `q` may show. An earlier step that is not done comes first. Within
 * the step of `q`, an earlier required question without an answer comes
 * next, which happens after a reload because answers live in page memory.
 */
export function redirectFor(
  q: Question,
  statuses: Readonly<Record<string, StepStatus>>,
  answered: (q: Question) => boolean,
): Question | null {
  const earlier = lockedBehind(q, statuses);
  if (earlier !== null) return firstQuestion(earlier);
  for (const s of siblings(q)) {
    if (s === q) break;
    if (!OPTIONAL.has(s) && !answered(s)) return s;
  }
  return null;
}

/**
 * The question to return to when saving `step` failed with `outcome`.
 * Organisation values that fail return to the privacy contact, and a
 * missing signatory returns to the role that has no holder.
 */
export function affectedQuestion(step: OnboardingStep, outcome: string): Question {
  switch (step) {
    case "organisation": return outcome === "legal_details" ? "name" : "privacy";
    case "agreements": case "branding": return "agreed";
    case "domains_and_email": return outcome === "invalid_values" ? "domain" : "records";
    case "identity": return "identity";
    case "inference": return "provider";
    case "payments": case "channels": return "platform";
    case "administrators": return outcome === "no_legal_signatory" ? "legal" : "financial";
  }
}
