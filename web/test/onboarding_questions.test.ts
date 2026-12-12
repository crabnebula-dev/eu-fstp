// R-TN-01: onboarding asks one question per screen. Each ledger step's
// questions are adjacent and in server order, so a step saves at the
// Continue of its last question and no step saves before an earlier one.
import { ONBOARDING_STEPS, type StepStatus } from "../src/onboarding/model.js";
import {
  QUESTIONS, SAVES, STEP_OF, affectedQuestion, firstQuestion, lockedBehind, redirectFor, resumeAt, type Question,
} from "../src/onboarding/questions.js";
import { ADMINS_FRESH_MS, sharedRead } from "../src/onboarding/admins.js";
import { assert, eq, test } from "./support/harness.js";

const all = (status: StepStatus): Record<string, StepStatus> => Object.fromEntries(ONBOARDING_STEPS.map((s) => [s, status]));
const upTo = (open: string): Record<string, StepStatus> => {
  const out: Record<string, StepStatus> = {};
  let reached = false;
  for (const s of ONBOARDING_STEPS) {
    if (s === open) reached = true;
    out[s] = reached ? (s === open ? "open" : "locked") : "validated";
  }
  return out;
};

test("r_tn_01_questions_save_every_step_once_in_server_order", () => {
  const saved = QUESTIONS.flatMap((q) => SAVES[q] ?? []);
  eq(saved, [...ONBOARDING_STEPS], "each step saved once, in the ledger order");
  for (const q of QUESTIONS) {
    const saving = SAVES[q];
    if (saving === undefined) continue;
    const step = STEP_OF[q];
    const last = QUESTIONS.filter((x) => STEP_OF[x] === step).pop();
    eq(last, q, `${q} is the last question of its step`);
  }
  const order = QUESTIONS.map((q) => STEP_OF[q]).filter((s): s is NonNullable<typeof s> => s !== null);
  eq(order.filter((s, i) => order.indexOf(s) !== i && order[i - 1] !== s), [], "each step's questions are adjacent");
});

test("r_tn_01_resume_opens_the_invitation_then_the_first_open_step", () => {
  eq(resumeAt(upTo("organisation"), false), "invite", "the invitation comes first");
  eq(resumeAt(upTo("organisation"), true), "name", "organisation starts at the registered name");
  eq(resumeAt(upTo("branding"), true), "agreed", "branding is confirmed with the agreements");
  eq(resumeAt(upTo("inference"), true), "provider", "inference starts at the service");
  eq(resumeAt(upTo("channels"), true), "platform", "channels is confirmed with payments");
  eq(resumeAt({ ...all("validated"), agreements: "skipped", administrators: "open" }, true), "financial", "a skipped step counts as done");
  eq(resumeAt(all("validated"), true), null, "every step done opens the review");
});

/** I-67, SoD-09: verification comes first but never blocks the questions. */
test("i67_resume_offers_verification_first_without_blocking", () => {
  eq(QUESTIONS[0], "verify", "verifying identity is the first screen");
  eq(STEP_OF.verify, null, "verification saves no setup step");
  eq(resumeAt(upTo("organisation"), false, "unverified"), "verify", "a fresh start opens verification");
  eq(resumeAt(upTo("organisation"), false, "pending"), "invite", "a requested check lets the person go on");
  eq(resumeAt(upTo("organisation"), false, "verified"), "invite", "a verified person goes on");
  eq(resumeAt(upTo("organisation"), true, "unverified"), "name", "once setup has started, the questions are not held back");
  eq(resumeAt(upTo("inference"), true, "unverified"), "provider", "a later step never returns to verification");
  eq(resumeAt(upTo("organisation"), false, null), "invite", "an unknown status changes nothing");
});

test("r_tn_01_a_question_after_an_unfinished_step_sends_back_to_it", () => {
  const none = (): boolean => false;
  const every = (): boolean => true;
  eq(redirectFor("identity", upTo("domains_and_email"), every), "domain", "a later step waits for the email step");
  eq(redirectFor("legal", upTo("organisation"), every), "name", "the earliest open step wins");
  eq(redirectFor("domain", upTo("domains_and_email"), none), null, "the first question of the open step shows");
  eq(redirectFor("invite", upTo("organisation"), none), null, "the invitation never redirects");
});

/** R-TN-01: a question of a later step names the earliest step that is not done; the deep-link notice leads there. */
test("r_tn_01_a_locked_question_names_the_earlier_step_that_keeps_it_locked", () => {
  eq(lockedBehind("identity", upTo("domains_and_email")), "domains_and_email", "a later step waits for the email step");
  eq(lockedBehind("legal", upTo("organisation")), "organisation", "the earliest open step wins");
  eq(lockedBehind("domain", upTo("domains_and_email")), null, "a question of the open step is not locked");
  eq(lockedBehind("legal", all("validated")), null, "every earlier step done");
  eq(lockedBehind("invite", upTo("organisation")), null, "the invitation belongs to no step");
  eq(lockedBehind("financial", { ...all("validated"), identity: "skipped", payments: "open" }), "payments", "a skipped step counts as done");
});

test("r_tn_01_after_a_reload_a_question_returns_to_its_first_unanswered_sibling", () => {
  const given = (answers: readonly Question[]) => (q: Question): boolean => answers.includes(q);
  eq(redirectFor("signers", upTo("organisation"), given([])), "name", "answers live in page memory only");
  eq(redirectFor("signers", upTo("organisation"), given(["name", "address"])), "privacy", "the first missing answer");
  eq(redirectFor("signers", upTo("organisation"), given(["name", "address", "privacy"])), null, "all earlier answers given");
  eq(redirectFor("legal", upTo("administrators"), given([])), null, "an optional earlier question does not block");
  eq(redirectFor("fallbacks", upTo("inference"), given(["provider"])), "model", "the model is required");
});

test("r_tn_01_a_failed_save_returns_to_the_question_it_affects", () => {
  eq(affectedQuestion("organisation", "invalid_values"), "privacy", "organisation values");
  eq(affectedQuestion("organisation", "legal_details"), "name", "legal details");
  eq(affectedQuestion("domains_and_email", "invalid_values"), "domain", "a bad domain");
  eq(affectedQuestion("domains_and_email", "probe_failed"), "records", "records not found");
  eq(affectedQuestion("administrators", "no_legal_signatory"), "legal", "a missing legal signatory");
  eq(affectedQuestion("administrators", "too_few_admins"), "financial", "too few administrators");
  for (const step of ONBOARDING_STEPS) {
    const q = affectedQuestion(step, "changed");
    assert(QUESTIONS.includes(q), `${step} returns to a question`);
    eq(firstQuestion(step) === "agreed" || QUESTIONS.indexOf(q) >= QUESTIONS.indexOf(firstQuestion(step)), true, `${step} returns within its own questions`);
  }
});

test("h07_one_admin_read_serves_every_view_while_fresh", async () => {
  let now = 1_000;
  let reads = 0;
  let answer = "done";
  const shared = sharedRead(async () => { reads++; return answer; }, (v) => v === "done", ADMINS_FRESH_MS, () => now);
  eq(await Promise.all([shared.read(), shared.read()]), ["done", "done"], "concurrent views share one read");
  now += ADMINS_FRESH_MS - 1;
  await shared.read();
  eq(reads, 1, "a fresh answer is reused");
  now += 1;
  await shared.read();
  eq(reads, 2, "a stale answer is read again");
  shared.forget();
  await shared.read();
  eq(reads, 3, "a change to the administrators reads again");
});

test("h07_a_refused_admin_read_is_not_shared", async () => {
  let reads = 0;
  const shared = sharedRead(async () => { reads++; return reads === 1 ? "refused" : "done"; }, (v) => v === "done", ADMINS_FRESH_MS, () => 0);
  eq(await shared.read(), "refused", "the first read is refused");
  eq(await shared.read(), "done", "Try again reads again");
  eq(await shared.read(), "done", "the success is then shared");
  eq(reads, 2, "two reads in all");
});
