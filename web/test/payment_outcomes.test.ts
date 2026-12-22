// The committee outcomes, the milestone acceptance queue and the withdrawal
// on the payment pages (R-PR-13, R-PR-14). Every value is synthetic.

import type { ApiClient, ApiOutcome, OperationRef } from "../src/core/api.js";
import { mountPostGrant } from "../src/grant/routes.js";
import { decodePayments } from "../src/grant/models.js";
import { JOURNEY_LABELS } from "../src/journey/messages.en.js";
import { withdrawable } from "../src/payments/pages.js";
import type { PageEnv } from "../src/reviewer/kit.js";
import { assert, eq, test } from "./support/harness.js";
import { fakeDocument, freshDom, FakeElement } from "./support/fakedom.js";

const g = globalThis as unknown as Record<string, unknown>;

/** A reply that stands for a network failure. */
const NETWORK = Symbol("network");
/** A reply that stands for a refusal over a conflict of interest. */
const CONFLICT = Symbol("conflict");

function env(replies: Readonly<Record<string, unknown>>): PageEnv {
  const api: ApiClient = {
    async call(op: OperationRef, params, _body, validate): Promise<ApiOutcome> {
      let path = op.path;
      for (const [k, v] of Object.entries(params)) {
        path = path.replace(`{${k}}`, v);
      }
      const r = replies[`${op.method} ${path}`];
      if (r === undefined) {
        return { kind: "refused", code: "refused", rule: "test" };
      }
      if (r === CONFLICT) {
        return { kind: "refused", code: "refused", rule: "I-03" };
      }
      if (r === NETWORK) {
        return { kind: "failed", reason: "network" };
      }
      return validate(r) ? { kind: "done", body: r } : { kind: "failed", reason: "invalid_response" };
    },
  };
  return { api, root: fakeDocument.body as unknown as HTMLElement, navigate: () => undefined };
}

async function open(path: string, replies: Readonly<Record<string, unknown>>): Promise<void> {
  freshDom();
  for (const n of ["HTMLSelectElement", "HTMLFormElement", "HTMLButtonElement", "HTMLTextAreaElement", "HTMLInputElement"]) {
    g[n] = FakeElement;
  }
  g["location"] = { protocol: "http:", hostname: "cell.localhost", port: "8650", pathname: path };
  await mountPostGrant(env(replies), path);
  await new Promise((r) => setTimeout(r, 20));
}

const text = (id?: string): string => (id === undefined ? fakeDocument.body : fakeDocument.getElementById(id))?.textContent ?? "";

function request(id: string, approved: string | null, more: Readonly<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    request: id,
    proposal: "3",
    status: "ACCEPTED",
    kind: "milestone",
    submission_checks: true,
    acceptance_checks: true,
    deliverables: [{ milestone: "7", status: "accepted", acceptances: 1, needed: 1, accepted_by_me: false, reason: null }],
    milestones_accepted: false,
    lines: [{ line: `${id}1`, milestone: "7", requested: "100.00", approved }],
    ...more,
  };
}

/** R-PR-14: two requests on one milestone are told apart by their reference and approved amount, and the confirmation names the one accepted. */
test("r_pr_14_queue_rows_of_one_milestone_are_distinct", async () => {
  const queue = [
    { task: "accept", request: request("41", "60.00") },
    { task: "accept", request: request("42", "40.00") },
  ];
  await open("/app/operations", {
    "GET /me/payment-queue": queue,
    "POST /payment-requests/42/milestone-acceptance": {},
    "POST /payment-requests/41/milestone-acceptance": {},
  });
  assert(text("ops-queue").includes("2 waiting"), text("ops-queue"));
  const rows = fakeDocument.documentElement.descendants().filter((e) => e.localName === "li" && e.getAttribute("data-request") !== null);
  eq(rows.length, 2, "two rows");
  const [a, b] = rows.map((r) => r.textContent ?? "");
  assert(a !== undefined && a.includes("Reference 41") && a.includes("60.00"), `the first: ${a}`);
  assert(b !== undefined && b.includes("Reference 42") && b.includes("40.00"), `the second: ${b}`);
  const opens = (rows[1]?.descendants() ?? []).filter((e) => e.localName === "a").map((e) => e.getAttribute("href"));
  eq(opens, ["/app/grants/3/payments/42"], "the coordinator opens the request");
  const button = fakeDocument.getElementById("ops-accept-42");
  assert(button !== null, "the button of 42");
  assert(fakeDocument.getElementById(button.getAttribute("aria-describedby") ?? "")?.textContent?.includes("42") === true, "the button is described by its reference");
  button.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(/request 42\b/.test(text("page-status")), `the confirmation: ${text("page-status")}`);
  // The count follows the queue, and the empty state shows once the last request left it.
  assert(text("ops-queue").includes("1 waiting") && !text("ops-queue").includes("2 waiting"), text("ops-queue"));
  eq(fakeDocument.getElementById("ops-queue-none"), null, "one is left");
  fakeDocument.getElementById("ops-accept-41")?.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(/request 41\b/.test(text("page-status")), `the confirmation: ${text("page-status")}`);
  assert(fakeDocument.getElementById("ops-queue-none") !== null, text("ops-queue"));
  assert(!/\d waiting/.test(text("ops-queue")), text("ops-queue"));
});

/** R-PR-14: a queued request that is not accepted yet shows the amounts asked for. */
test("r_pr_14_queue_row_shows_the_amount_of_each_line", async () => {
  const lines = [
    { line: "1", milestone: "7", requested: "100.00", approved: "60.00" },
    { line: "2", milestone: "8", requested: "50.00", approved: null },
  ];
  await open("/app/operations", { "GET /me/payment-queue": [{ task: "review", request: request("41", null, { status: "UNDER_REVIEW", lines }) }] });
  assert(text().includes("Milestone 7: 60.00 EUR approved"), text("ops-queue"));
  assert(text().includes("Milestone 8: 50.00 EUR requested"), text("ops-queue"));
});

/** R-PR-13: the grantee reads the milestone, the outcome and its reason on the request page. */
test("r_pr_13_request_page_shows_the_reason_of_each_outcome", async () => {
  for (const [status, words] of [
    ["changes_requested", "Changes requested"],
    ["rejected", "Rejected"],
  ] as const) {
    const d = { milestone: "7", status, acceptances: 0, needed: 1, accepted_by_me: false, reason: "SYNTHETIC: the tag is missing" };
    const r = request("41", "60.00", { status: status === "rejected" ? "ACCEPTED" : "CHANGES_REQUESTED", deliverables: [d] });
    await open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [r] });
    const table = text("pay-deliverables-table");
    assert(table.includes("7") && table.includes(words), `${status}: ${table}`);
    assert(table.includes("Reason: SYNTHETIC: the tag is missing"), `${status}: ${table}`);
  }
});

/** R-PR-13: a row without a reason says nothing about one, and the decoder refuses a reason that is no text. */
test("r_pr_13_reason_decodes_strictly", async () => {
  await open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [request("41", "60.00")] });
  assert(!text("pay-deliverables-table").includes("Reason"), text("pay-deliverables-table"));
  const d = { milestone: "7", status: "rejected", acceptances: 0, needed: 1 };
  eq(decodePayments([request("41", null, { deliverables: [d] })])?.[0]?.deliverables[0]?.reason, null, "absent means none");
  eq(decodePayments([request("41", null, { deliverables: [{ ...d, reason: 7 }] })]), null, "a number");
  eq(decodePayments([request("41", null, { deliverables: [{ ...d, accepted_by_me: "no" }] })]), null, "not a boolean");
});

/** R-PR-13, I-98: the count of acceptances stays visible, and a reviewer who accepted gets no second form. */
test("r_pr_13_partial_quorum_keeps_the_count_and_offers_no_second_vote", async () => {
  const d = (mine: boolean): unknown => ({ milestone: "7", status: "open", acceptances: 1, needed: 2, accepted_by_me: mine, reason: null });
  const view = (mine: boolean): unknown => ({
    ...request("41", null, { status: "UNDER_REVIEW", can_decide: true, deliverables: [d(mine)] }),
    lines: [{ line: "411", milestone: "7", requested: "100.00", approved: null, location: null, release: null, licence: null, report: null }],
  });
  const path = "GET /grants/3/payment-requests/41/line-review";
  await open("/app/grants/3/payments/41", { [path]: view(false) });
  assert(text().includes("Waiting for review: 1 of 2 acceptances"), "the count");
  assert(fakeDocument.getElementById("pay-deliverables-form-7") !== null, "the other reviewer can act");
  await open("/app/grants/3/payments/41", { [path]: view(true) });
  assert(text().includes("Waiting for review: 1 of 2 acceptances"), "the count");
  assert(fakeDocument.getElementById("pay-deliverables-form-7") === null, "no second vote");
  const done = { milestone: "7", status: "accepted", acceptances: 2, needed: 2, accepted_by_me: false, reason: null };
  await open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [request("41", "60.00", { deliverables: [done] })] });
  assert(text("pay-deliverables-table").includes("Accepted: 2 of 2 acceptances"), text("pay-deliverables-table"));
});

/** R-PR-13: the activity log calls one vote one vote, not an accepted milestone. */
test("r_pr_13_diary_tells_one_vote_from_an_accepted_milestone", () => {
  const s = JOURNEY_LABELS["journey.diary.sentence.payment_deliverables_accepted"] ?? "";
  assert(/^A committee reviewer accepted/.test(s), s);
  for (const k of ["changes_requested", "rejected"]) {
    const r = JOURNEY_LABELS[`journey.diary.sentence.payment_deliverables_${k}`] ?? "";
    assert(r.includes("The payment request shows the milestone and the reason."), r);
  }
});

/** R-PR-13, R-PR-14: the lead withdraws wherever the cell allows it: until the release, in every status that waits. */
test("r_pr_13_r_pr_14_withdraw_is_offered_until_the_release", async () => {
  const open_ = ["SUBMITTED", "CHECKS_FAILED", "UNDER_REVIEW", "CHANGES_REQUESTED", "ACCEPTED", "PAYMENT_APPROVED"] as const;
  for (const s of open_) {
    eq(withdrawable(s), true, s);
  }
  for (const s of ["RELEASED", "PAID", "REJECTED", "WITHDRAWN", "CLOSED"] as const) {
    eq(withdrawable(s), false, s);
  }
  const rejected = { milestone: "7", status: "rejected", acceptances: 0, needed: 1, accepted_by_me: false, reason: null };
  for (const deliverables of [[rejected], undefined]) {
    await open("/app/grants/3/payments/41", {
      "GET /grants/3/payment-requests": [request("41", "60.00", deliverables === undefined ? {} : { deliverables })],
    });
    assert(fakeDocument.getElementById("pay-withdraw-submit") !== null, "Withdraw is offered on the accepted request");
  }
});

const REVIEW = "GET /grants/3/payment-requests/41/line-review";
const DECIDE = "POST /payment-requests/41/milestones/7/deliverables";

/** The row of milestone `m`, as one of `needed` reviewers reads it. */
const open1 = (m: string, acceptances: number, needed: number, mine = false): Record<string, unknown> => ({
  milestone: m,
  status: "open",
  acceptances,
  needed,
  accepted_by_me: mine,
  reason: null,
});

/** The line review view of request 41. `lines` gives each milestone's approved amount. */
function lineReview(lines: Readonly<Record<string, string | null>>, more: Readonly<Record<string, unknown>>): Record<string, unknown> {
  return request("41", null, {
    can_decide: true,
    ...more,
    lines: Object.entries(lines).map(([m, approved]) => ({
      line: `41${m}`,
      milestone: m,
      requested: "100.00",
      approved,
      location: null,
      release: null,
      licence: null,
      report: null,
    })),
  });
}

/** Opens `view`, submits `form`, and gives the page text once the cell closed the view. */
async function decideLast(view: Record<string, unknown>, post: string, form: string, fill: Readonly<Record<string, string>> = {}): Promise<string> {
  const replies: Record<string, unknown> = { [REVIEW]: view, [post]: {} };
  await open("/app/grants/3/payments/41", replies);
  for (const [id, value] of Object.entries(fill)) {
    const e = fakeDocument.getElementById(id) as unknown as { value: string } | null;
    assert(e !== null, `the field ${id}`);
    e.value = value;
  }
  delete replies[REVIEW];
  const f = fakeDocument.getElementById(form);
  assert(f !== null, `the form ${form}`);
  f.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }) as never);
  await new Promise((r) => setTimeout(r, 20));
  return text("pay-review-next");
}

/** R-PR-13, P-80: after a partial quorum the next one to act is another assigned reviewer. */
test("r_pr_13_after_a_partial_quorum_another_reviewer_acts_next", async () => {
  const said = await decideLast(lineReview({ 7: "60.00" }, { deliverables: [open1("7", 0, 2)] }), DECIDE, "pay-deliverables-form-7");
  assert(said.startsWith("Your decision is recorded."), said);
  assert(said.includes("another assigned reviewer"), said);
  assert(!/finance|coordinator/i.test(said), said);
});

/** R-PR-13, R-PR-14: after the last acceptance the FSTP coordinator acts next, not finance. */
test("r_pr_14_after_the_full_quorum_the_coordinator_acts_next", async () => {
  for (const [have, needed] of [
    [0, 1],
    [1, 2],
  ] as const) {
    // Milestone 8 ended at zero, so its missing acceptance holds nothing back.
    const deliverables = [open1("7", have, needed), { ...open1("8", 0, needed), status: "not_required" }];
    const said = await decideLast(lineReview({ 7: "60.00", 8: "0.00" }, { deliverables }), DECIDE, "pay-deliverables-form-7");
    assert(said.startsWith("Your decision is recorded."), said);
    assert(said.includes("The FSTP coordinator"), said);
    assert(!/finance/i.test(said), said);
  }
});

/** R-PR-13: a return sends the request to the grantee, and a rejection ends it. */
test("r_pr_13_after_a_return_or_a_rejection_the_grantee_is_named", async () => {
  const view = (): Record<string, unknown> => lineReview({ 7: "60.00" }, { deliverables: [open1("7", 0, 1)] });
  const why = { "pay-deliverables-reason-7": "SYNTHETIC: the tag is missing" };
  const back = await decideLast(view(), DECIDE, "pay-deliverables-form-7", { ...why, "pay-deliverables-choice-7": "changes" });
  assert(back.startsWith("Your decision is recorded."), back);
  assert(back.includes("The grantee acts next"), back);
  const no = await decideLast(view(), DECIDE, "pay-deliverables-form-7", { ...why, "pay-deliverables-choice-7": "reject" });
  assert(no.includes("cannot be paid"), no);
  assert(![back, no].some((x) => /finance|coordinator/i.test(x)), `${back} ${no}`);
});

/** R-PR-08: the last line decision names who acts next too, also when every line ended at zero. */
test("r_pr_08_after_the_last_line_the_next_one_is_named", async () => {
  const post = "POST /payment-requests/41/lines/417/decision";
  const view = (d: Record<string, unknown>): Record<string, unknown> => lineReview({ 7: null }, { status: "UNDER_REVIEW", deliverables: [d] });
  const partial = await decideLast(view(open1("7", 1, 2, true)), post, "pay-review-form-417");
  assert(partial.includes("another assigned reviewer"), partial);
  const full = await decideLast(view({ ...open1("7", 1, 1, true), status: "accepted" }), post, "pay-review-form-417");
  assert(full.includes("The FSTP coordinator"), full);
  const zero = await decideLast(view(open1("7", 0, 1)), post, "pay-review-form-417", {
    "pay-review-amount-417": "0.00",
    "pay-review-reason-417": "SYNTHETIC: not delivered",
  });
  assert(zero.includes("nothing is paid"), zero);
});

/** R-PR-13, I-99: a milestone at zero asks for no review, and no committee form shows after the coordinator accepted. */
test("r_pr_13_zero_milestone_and_accepted_request_offer_no_committee_form", async () => {
  const zero = { ...open1("8", 0, 1), status: "not_required" };
  const done = { ...open1("7", 1, 1), status: "accepted" };
  const form = (m: string): unknown => fakeDocument.getElementById(`pay-deliverables-form-${m}`);
  await open("/app/grants/3/payments/41", { [REVIEW]: lineReview({ 7: "60.00", 8: "0.00" }, { deliverables: [open1("7", 0, 1), zero] }) });
  assert(text("pay-deliverables-table").includes("No review needed"), text("pay-deliverables-table"));
  assert(form("7") !== null && form("8") === null, "only the milestone with an amount is reviewed");
  for (const accepted of [false, true]) {
    const r = request("41", "60.00", { deliverables: [done, open1("8", 0, 1)], milestones_accepted: accepted });
    await open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [r] });
    eq(form("8") !== null, !accepted, `milestones accepted: ${String(accepted)}`);
  }
});

/** R-PR-13: an outcome the cell can no longer show is said to be missing, not open. */
test("r_pr_13_a_missing_outcome_is_named", async () => {
  const d = { ...open1("7", 0, 1), status: "unknown" };
  await open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [request("41", "60.00", { status: "CHANGES_REQUESTED", deliverables: [d] })] });
  const said = text("pay-deliverables-table");
  assert(said.includes("cannot show the outcome") && !said.includes("Waiting"), said);
});

/** R-PR-13, I-98: without a committee review the page says so, claims no acceptance, and finance waits for the coordinator only. */
test("r_pr_13_a_programme_without_committee_review_says_so", async () => {
  const none = { ...open1("7", 0, 0), status: "not_required" };
  const page = (more: Readonly<Record<string, unknown>>): Promise<void> =>
    open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [request("41", "60.00", { deliverables: [none], ...more })] });
  await page({});
  const said = text("pay-deliverables-table");
  assert(said.includes("This programme has no committee review"), said);
  assert(!said.includes("Accepted") && !said.includes("No amount was approved"), said);
  const callout = fakeDocument.getElementById("pay-approve-waits");
  eq(callout?.getAttribute("data-callout") ?? null, "milestones-open", "the coordinator is next");
  assert(!text("pay-approve-waits").includes("committee"), text("pay-approve-waits"));
  await page({ milestones_accepted: true });
  assert(fakeDocument.getElementById("pay-approve-submit") !== null, "finance can approve");
  await page({ deliverables: [{ ...none, status: "rejected" }], milestones_accepted: true });
  assert(fakeDocument.getElementById("pay-approve-submit") === null, "a rejection still blocks");
  await page({ deliverables: [{ ...none, status: "accepted", acceptances: 1 }] });
  assert(!text("pay-deliverables-table").includes("of 0"), text("pay-deliverables-table"));
});

/** R-PR-13: a milestone at zero keeps its own reason for needing no review. */
test("r_pr_13_a_milestone_at_zero_names_the_amount", async () => {
  const none = { ...open1("7", 0, 1), status: "not_required" };
  await open("/app/grants/3/payments/41", { "GET /grants/3/payment-requests": [request("41", "0.00", { deliverables: [none] })] });
  assert(text("pay-deliverables-table").includes("No amount was approved for this milestone"), text("pay-deliverables-table"));
});

/** R-PR-13: a reason that did not load keeps the outcome on the page, says so, and loads on a second try. An erased one is silent. */
test("r_pr_13_a_reason_that_did_not_load_can_be_tried_again", async () => {
  const d = (more: Readonly<Record<string, unknown>>): unknown => ({ ...open1("7", 0, 1), status: "changes_requested", ...more });
  const row = (more: Readonly<Record<string, unknown>>): unknown => [request("41", "60.00", { status: "CHANGES_REQUESTED", deliverables: [d(more)] })];
  const path = "GET /grants/3/payment-requests";
  const replies: Record<string, unknown> = { [path]: row({ reason_failed: true }) };
  await open("/app/grants/3/payments/41", replies);
  assert(text("pay-deliverables-table").includes("Changes requested"), "the outcome stays");
  assert(text("pay-deliverables-table").includes("The reason could not be loaded. You can try again."), text("pay-deliverables-table"));
  replies[path] = row({ reason: "SYNTHETIC: the tag is missing", reason_failed: false });
  const again = fakeDocument.getElementById("pay-reason-retry");
  assert(again !== null, "the button");
  again.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(text("pay-deliverables-table").includes("Reason: SYNTHETIC: the tag is missing"), text("pay-deliverables-table"));
  assert(!text("pay-deliverables-table").includes("could not be loaded"), text("pay-deliverables-table"));
  assert(fakeDocument.getElementById("pay-reason-retry") === null, "nothing left to load");
  await open("/app/grants/3/payments/41", { [path]: row({ reason_failed: false }) });
  assert(!text().includes("could not be loaded") && fakeDocument.getElementById("pay-reason-retry") === null, "an erased reason is silent");
  eq(decodePayments([request("41", null, { deliverables: [d({ reason_failed: 1 })] })]), null, "not a boolean");
});

/** R-PR-13: a refresh that fails after a decision is no handoff. The decision is confirmed, and the reviewer can load the page again and decide the next milestone. */
test("r_pr_13_a_failed_refresh_is_not_a_handoff", async () => {
  const view = (ds: unknown[]): Record<string, unknown> => lineReview({ 7: "60.00", 8: "40.00" }, { deliverables: ds });
  const replies: Record<string, unknown> = { [REVIEW]: view([open1("7", 0, 1), open1("8", 0, 1)]), [DECIDE]: {} };
  await open("/app/grants/3/payments/41", replies);
  replies[REVIEW] = NETWORK;
  const form = fakeDocument.getElementById("pay-deliverables-form-7");
  assert(form !== null, "the form of 7");
  form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }) as never);
  await new Promise((r) => setTimeout(r, 20));
  const said = text();
  assert(said.includes("Your decision is recorded."), said);
  assert(!said.includes("another assigned reviewer") && !said.includes("no longer waiting"), said);
  assert(fakeDocument.getElementById("pay-review-next") === null, "no next step is named");
  replies[REVIEW] = view([{ ...open1("7", 1, 1, true), status: "accepted" }, open1("8", 0, 1)]);
  const again = fakeDocument.getElementById("pay-review-retry");
  assert(again !== null, "the retry button");
  again.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(fakeDocument.getElementById("pay-deliverables-form-8") !== null, "milestone 8 can be decided");
});

/** R-PR-13, I-98: finance reads that a request with rejected deliverables cannot be paid, never that it waits, also when the rejected milestone ended at zero. */
test("r_pr_13_finance_reads_that_a_rejected_request_cannot_be_paid", async () => {
  const rejected = { milestone: "7", status: "rejected", acceptances: 0, needed: 1, accepted_by_me: false, reason: null, reason_failed: false };
  for (const approved of ["60.00", "0.00"]) {
    await open("/app/grants/3/payments/41", {
      "GET /grants/3/payment-requests": [request("41", approved, { deliverables: [rejected] })],
    });
    const callout = fakeDocument.getElementById("pay-approve-waits");
    assert(callout !== null, "the finance callout");
    eq(callout.getAttribute("data-callout"), "deliverables-rejected", approved);
    const said = callout.textContent ?? "";
    assert(said.includes("cannot be paid") && said.includes("withdraw") && said.includes("close"), said);
    assert(!said.includes("can be approved once"), said);
    assert(fakeDocument.getElementById("pay-approve-submit") === null, "no approval");
  }
});

/** R-PR-14: a coordinator who also holds an Operations role reads `payment.status`, and still sees the evidence of each line beside their Operations action. */
test("r_pr_14_coordinator_with_an_operations_role_sees_the_evidence", async () => {
  const status = "GET /grants/3/payment-requests";
  const row = request("41", "60.00", { milestones_accepted: true });
  const line = { ...(row["lines"] as readonly Record<string, unknown>[])[0], location: "https://forge.example/synthetic/repo", release: "v1.0.0", licence: "MIT", report: "SYNTHETIC DELIVERY REPORT" };
  await open("/app/grants/3/payments/41", { [status]: [row], [REVIEW]: { ...row, can_decide: false, lines: [line] } });
  const lines = text("pay-lines-table");
  for (const said of ["60.00", "https://forge.example/synthetic/repo", "v1.0.0", "MIT", "SYNTHETIC DELIVERY REPORT"]) {
    assert(lines.includes(said), `${said}: ${lines}`);
  }
  assert(fakeDocument.getElementById("pay-approve-submit") !== null, "the finance action stays");
});

/** R-PR-14, I-03: a refused evidence read leaves the page as it was, and one that failed says so. */
test("r_pr_14_a_missing_evidence_read_keeps_the_request_page", async () => {
  const status = "GET /grants/3/payment-requests";
  const rows = [request("41", "60.00", { milestones_accepted: true })];
  await open("/app/grants/3/payments/41", { [status]: rows });
  assert(text("pay-lines-table").includes("60.00") && !text("pay-lines-table").includes("Deliverable location"), text("pay-lines-table"));
  eq(fakeDocument.getElementById("pay-evidence-failed"), null, "a refusal is silent");
  await open("/app/grants/3/payments/41", { [status]: rows, [REVIEW]: NETWORK });
  assert(text("pay-lines-table").includes("60.00"), text("pay-lines-table"));
  assert(fakeDocument.getElementById("pay-evidence-failed") !== null, "a failure is said");
  assert(fakeDocument.getElementById("pay-approve-submit") !== null, "the finance action stays");
});

/** R-PR-14: a reviewer who is also the coordinator keeps the request and its evidence, read only, once their last line decision is recorded. */
test("r_pr_14_a_reviewer_who_is_the_coordinator_keeps_the_request_after_deciding", async () => {
  const seen = (approved: string | null, more: Record<string, unknown>): Record<string, unknown> => {
    const v = lineReview({ 7: approved }, { deliverables: [open1("7", 1, 1, true)], ...more });
    const lines = v["lines"] as readonly Record<string, unknown>[];
    return { ...v, lines: lines.map((l) => ({ ...l, location: "https://forge.example/synthetic/repo", report: "SYNTHETIC DELIVERY REPORT" })) };
  };
  const replies: Record<string, unknown> = { [REVIEW]: seen(null, { status: "UNDER_REVIEW" }), "POST /payment-requests/41/lines/417/decision": {} };
  await open("/app/grants/3/payments/41", replies);
  const form = fakeDocument.getElementById("pay-review-form-417");
  assert(form !== null, "the line decision");
  replies[REVIEW] = seen("60.00", { status: "ACCEPTED", can_decide: false });
  form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }) as never);
  await new Promise((r) => setTimeout(r, 20));
  const lines = text("pay-lines-table");
  for (const said of ["60.00", "https://forge.example/synthetic/repo", "SYNTHETIC DELIVERY REPORT"]) {
    assert(lines.includes(said), `${said}: ${lines}`);
  }
  eq(fakeDocument.getElementById("pay-status")?.getAttribute("data-status"), "ACCEPTED", "the new status");
  assert(text().includes("You can read this request and its evidence"), text());
  eq(fakeDocument.getElementById("pay-review-next"), null, "the view stays, so no message replaces it");
  eq(fakeDocument.getElementById("pay-review-form-417"), null, "no second decision");
});

/** I-03, R-PR-14: a coordinator with a conflict reads in plain words why the acceptance is refused and who can act. */
test("i03_r_pr_14_a_conflict_refusal_is_said_in_plain_words", async () => {
  await open("/app/operations", {
    "GET /me/payment-queue": [{ task: "accept", request: request("41", "60.00") }],
    "POST /payment-requests/41/milestone-acceptance": CONFLICT,
  });
  fakeDocument.getElementById("ops-accept-41")?.click();
  await new Promise((r) => setTimeout(r, 20));
  const said = text();
  assert(said.includes("You have a conflict of interest on this proposal"), said);
  assert(said.includes("Another FSTP coordinator"), said);
  assert(!said.includes("I-03"), said);
  assert(text("ops-queue").includes("60.00"), "the request stays, not accepted");
});
