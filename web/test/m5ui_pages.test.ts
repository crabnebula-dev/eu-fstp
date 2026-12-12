// A smoke test of the post-grant pages over the fake DOM (R-NF-03): each
// page mounts against canned replies of the cell, renders its role's
// actions and sends the bodies that `fstp-api-core` reads. Nothing here
// replaces the browser run of `e2e/`.

import type { ApiClient, ApiOutcome, OperationRef } from "../src/core/api.js";
import { mountPostGrant } from "../src/grant/routes.js";
import type { PageEnv } from "../src/reviewer/kit.js";
import { assert, test } from "./support/harness.js";
import { fakeDocument, freshDom } from "./support/fakedom.js";
import { FakeElement } from "./support/fakedom.js";

const g = globalThis as unknown as Record<string, unknown>;

interface Sent {
  readonly path: string;
  readonly body: unknown;
}

function env(replies: Readonly<Record<string, unknown>>, sent: Sent[]): PageEnv {
  const api: ApiClient = {
    async call(op: OperationRef, params, body, validate): Promise<ApiOutcome> {
      let path = op.path;
      for (const [k, v] of Object.entries(params)) {
        path = path.replace(`{${k}}`, v);
      }
      sent.push({ path: `${op.method} ${path}`, body });
      const r = replies[`${op.method} ${path}`];
      if (r === undefined) {
        return { kind: "refused", code: "refused", rule: "test" };
      }
      return validate(r) ? { kind: "done", body: r } : { kind: "failed", reason: "invalid_response" };
    },
  };
  return { api, root: fakeDocument.body as unknown as HTMLElement, navigate: () => undefined };
}

function text(): string {
  return fakeDocument.body.textContent ?? "";
}

function prepare(): void {
  freshDom();
  for (const n of ["HTMLSelectElement", "HTMLFormElement", "HTMLButtonElement", "HTMLTextAreaElement"]) {
    g[n] = FakeElement;
  }
  g["location"] = { protocol: "http:", hostname: "cell.localhost", port: "8650", pathname: "/app/grants/3" };
}

const OVERVIEW = { proposal: "3", state: "NEGOTIATION", determination: null, amount: null, paid: "0.00", contract: null, requests: 0 };

/** R-NG-03: the grant page of a proposal in negotiation names its state and offers the amount determination. */
test("r_ng_03_grant_page_renders_state_and_determination_form", async () => {
  prepare();
  const sent: Sent[] = [];
  const ok = await mountPostGrant(env({ "GET /grants/3": OVERVIEW }, sent), "/app/grants/3");
  assert(ok, "the route is mounted");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("NEGOTIATION"), `the formal state is shown: ${text().slice(0, 200)}`);
  assert(text().includes("Determine the grant amount"), "the determination form is offered");
});

/** R-CT-04: the contract page of a not yet drafted contract says so, and the programme manager can draft it. */
test("r_ct_04_contract_page_says_not_drafted", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /grants/3/contract": { proposal: "3", contract: null, status: null, versions: [] } }, sent), "/app/grants/3/contract");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("The contract is not drafted yet."), text().slice(0, 300));
});

/** I-58: the payment list shows each request with its status and the checks-failed callout. */
test("i58_payment_list_shows_status_and_the_checks_failed_callout", async () => {
  prepare();
  const sent: Sent[] = [];
  const row = { request: "7", proposal: "3", status: "CHECKS_FAILED", kind: "milestone", submission_checks: false, acceptance_checks: false, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: null }] };
  await mountPostGrant(env({ "GET /grants/3/payment-requests": [row] }, sent), "/app/grants/3/payments");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("Checks failed"), "the plain status is shown");
  assert(text().includes("CHECKS_FAILED"), "the formal state is beside it (I-96)");
  assert(text().includes("Resubmitting creates a new request reference"), "the callout");
});

/** SoD-04: the operations page lists the release queue with a link to each request and states the separation. */
test("r_nf_03_operations_page_lists_the_queue", async () => {
  prepare();
  const sent: Sent[] = [];
  const request = { request: "7", proposal: "3", status: "PAYMENT_APPROVED", kind: "milestone", submission_checks: true, acceptance_checks: true, lines: [] };
  await mountPostGrant(env({ "GET /me/payment-queue": [{ task: "release", request }] }, sent), "/app/operations");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("To release"), text().slice(0, 300));
  assert(text().includes("Approver and releaser are different people"), "the separation is stated");
});

/** I-30 and P-30: a sent contract with an unsigned party of the caller offers the signature routes and the decline. */
test("i30_contract_page_offers_signing_and_decline_before_a_signature", async () => {
  prepare();
  const sent: Sent[] = [];
  const view = {
    proposal: "3",
    contract: "5",
    status: "sent",
    versions: [{ version: 1, state: "sent", parties: [{ field: "lead", role: "lead", signed: false, mine: true }, { field: "signatory", role: "signatory", signed: false, mine: false }], revisions: 1, digest: "00".repeat(32), open_changes: [] }],
  };
  await mountPostGrant(env({ "GET /grants/3/contract": view }, sent), "/app/grants/3/contract");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("Sign the contract"), "signing is offered");
  assert(text().includes("Decline the contract"), "decline is offered before any signature (R-NG-04)");
  assert(text().includes("A signed version never changes"), "immutability is stated");
});

/** I-32 and SoD-12: a request under review shows the line review form for the reviewer. */
test("i32_payment_request_page_shows_line_review", async () => {
  prepare();
  const sent: Sent[] = [];
  const row = { request: "7", proposal: "3", status: "UNDER_REVIEW", kind: "milestone", submission_checks: true, acceptance_checks: true, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: null }] };
  await mountPostGrant(env({ "GET /grants/3/payment-requests": [row] }, sent), "/app/grants/3/payments/7");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("Line review"), text().slice(0, 300));
  assert(text().includes("Approver and releaser are different people"), "SoD-04 is stated");
});

/** R-RP-03: a report the caller generated cannot be approved by the caller. */
test("r_rp_03_report_page_holds_back_approval_of_own_report", async () => {
  prepare();
  const sent: Sent[] = [];
  const mk = (report: string, mine: boolean): unknown => ({ report, kind: "audit_file", call: "2", programme: null, document: "00".repeat(32), template: "horizon-europe/audit_file/1", generated_by_me: mine, approved: false });
  await mountPostGrant(env({ "GET /programmes/5/reports": [mk("11", true), mk("12", false)] }, sent), "/app/programmes/5/reports");
  await new Promise((r) => setTimeout(r, 20));
  assert(fakeDocument.getElementById("ops-report-approve-12") !== null, "the other person's report can be approved");
  assert(fakeDocument.getElementById("ops-report-approve-11") === null, "an own report cannot");
  assert(text().includes("You generated this report, so another person approves it."), "the reason is shown");
});

/** R-NF-03, I-96: a payment request reads as an ordinal and a milestone, never as its 64-bit reference, and the chip shows one label. */
test("r_nf_03_payment_labels_are_human_and_the_chip_is_not_doubled", async () => {
  prepare();
  const sent: Sent[] = [];
  const id = "5563071439709405207";
  const row = { request: id, proposal: "1001", status: "UNDER_REVIEW", kind: "milestone", submission_checks: true, acceptance_checks: true, lines: [{ line: "8", milestone: "1", requested: "100.00", approved: null }] };
  await mountPostGrant(env({ "GET /grants/1001/payment-requests": [row] }, sent), "/app/grants/1001/payments");
  await new Promise((r) => setTimeout(r, 20));
  const t = text();
  assert(t.includes("Payment request 1") && !t.includes("milestone 1"), t.slice(0, 400));
  assert(!t.includes(id), "the reference is not a label");
  assert(!t.includes("Open request"), "no raw id label");
  assert(t.includes("Under review (UNDER_REVIEW)"), "one visible label, the code kept as hidden text");
});

/** R-NF-03: the operations queue labels a request by its milestone and shows a contract state as a translated chip. */
test("r_nf_03_operations_labels_have_no_raw_ids_or_enums", async () => {
  prepare();
  const sent: Sent[] = [];
  const request = { request: "5563071439709405207", proposal: "1001", status: "UNDER_REVIEW", kind: "milestone", submission_checks: true, acceptance_checks: true, lines: [{ line: "8", milestone: "1", requested: "100.00", approved: null }] };
  const toSign = [{ proposal: "1001", contract: "12", version: 1, field: "signatory", role: "signatory", state: "signed_by_grantee", digest: "ab".repeat(32) }];
  await mountPostGrant(env({ "GET /me/payment-queue": [{ task: "review", request }], "GET /me/contracts-awaiting-signature": toSign }, sent), "/app/operations");
  await new Promise((r) => setTimeout(r, 20));
  const t = text();
  assert(t.includes("Payment request of proposal 1001"), t.slice(0, 500));
  assert(!t.includes("milestone 1"), "no milestone id");
  assert(!t.includes("Request 5563071439709405207"), "no raw id label");
  assert(t.includes("Contract of proposal 1001") && t.includes("Signed by the grantee"), t.slice(0, 600));
  assert(!t.includes("signed_by_grantee signed_by_grantee"), "no doubled enum");
});

/** The review page of request 7 on grant 3, with `row` as the cell's reply. */
async function reviewPage(row: unknown): Promise<string> {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /grants/3/payment-requests": [row] }, sent), "/app/grants/3/payments/7");
  await new Promise((r) => setTimeout(r, 20));
  return text();
}

function button(id: string): FakeElement {
  const el = fakeDocument.getElementById(id) as FakeElement | null;
  assert(el !== null, `${id} is on the page`);
  return el as FakeElement;
}

/**
 * I-32, R-PR-08: while the acceptance checks have not passed, the review page says that the
 * automated checks are still running, shows them as running rather than not passed, and holds
 * back the decision on the last open line, which the cell would refuse under I-32.
 */
test("i32_review_holds_the_last_line_while_checks_run", async () => {
  const row = { request: "7", proposal: "3", status: "UNDER_REVIEW", kind: "milestone", submission_checks: true, acceptance_checks: false, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: null }] };
  const t = await reviewPage(row);
  assert(t.includes("The automated acceptance checks are still running."), t.slice(0, 600));
  assert(t.includes("Acceptance checks: Running"), "the acceptance run shows as running");
  assert(!t.includes("Not passed"), "a run still to come is not shown as failed");
  assert(t.includes("Check again"), "the reviewer can look again");
  assert((button("pay-review-submit-8") as unknown as { disabled: boolean }).disabled, "the last line waits");
});

/** I-32: once both runs passed, the last line's decision is open and no running note shows. */
test("i32_review_opens_the_last_line_once_checks_pass", async () => {
  const row = { request: "7", proposal: "3", status: "UNDER_REVIEW", kind: "milestone", submission_checks: true, acceptance_checks: true, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: null }] };
  const t = await reviewPage(row);
  assert(!t.includes("still running"), "no running note");
  assert(t.includes("Acceptance checks: Passed"), "the acceptance run passed");
  assert(!(button("pay-review-submit-8") as unknown as { disabled: boolean }).disabled, "the last line is open");
});

/** I-32: with checks running, only the last open line waits; the other lines can be decided. */
test("i32_review_holds_only_the_last_open_line", async () => {
  const two = { request: "7", proposal: "3", status: "UNDER_REVIEW", kind: "milestone", submission_checks: true, acceptance_checks: false, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: null }, { line: "10", milestone: "11", requested: "50.00", approved: null }] };
  await reviewPage(two);
  assert(!(button("pay-review-submit-8") as unknown as { disabled: boolean }).disabled, "line 8 is open while another line is open");
  assert(!(button("pay-review-submit-10") as unknown as { disabled: boolean }).disabled, "line 10 is open while another line is open");
  const one_left = { ...two, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: "100.00" }, { line: "10", milestone: "11", requested: "50.00", approved: null }] };
  await reviewPage(one_left);
  assert((button("pay-review-submit-10") as unknown as { disabled: boolean }).disabled, "the last open line waits");
});

/** R-PR-02, I-32: a request whose checks failed says so and names who acts next. */
test("i32_r_pr_02_failed_checks_name_who_acts", async () => {
  const row = { request: "7", proposal: "3", status: "CHECKS_FAILED", kind: "milestone", submission_checks: false, acceptance_checks: false, lines: [{ line: "8", milestone: "9", requested: "100.00", approved: null }] };
  const t = await reviewPage(row);
  assert(t.includes("The automated checks did not pass."), t.slice(0, 600));
  assert(t.includes("The grantee acts next"), "the page names who acts");
  assert(t.includes("Acceptance checks: Not passed"), "a run that cannot come shows as not passed");
});

const MILESTONE = { milestone: "9", amount: "500.00", paid: "0.00", due: "2027-03-01", pending: null, available: "500.00", closed: false };

/** I-58, R-NF-03: during negotiation the payment list offers no request; it says when one opens. */
test("i58_payment_list_offers_no_request_before_execution", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /grants/3/payment-requests": [], "GET /grants/3": OVERVIEW }, sent), "/app/grants/3/payments");
  await new Promise((r) => setTimeout(r, 20));
  assert(!text().includes("New payment request"), "no request link in negotiation");
  assert(text().includes("once the contract is in force"), `when requests open: ${text().slice(0, 300)}`);
});

/** I-58: in execution the payment list offers the request form. */
test("i58_payment_list_offers_a_request_in_execution", async () => {
  prepare();
  const sent: Sent[] = [];
  const running = { ...OVERVIEW, state: "IN_EXECUTION", milestones: [MILESTONE] };
  await mountPostGrant(env({ "GET /grants/3/payment-requests": [], "GET /grants/3": running }, sent), "/app/grants/3/payments");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().includes("New payment request"), "the request link");
  assert(!text().includes("once the contract is in force"), "no waiting line");
});

/** I-58: a failed overview read offers neither the link nor a guess about the state. */
test("i58_payment_list_offers_nothing_when_the_state_is_unknown", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /grants/3/payment-requests": [] }, sent), "/app/grants/3/payments");
  await new Promise((r) => setTimeout(r, 20));
  assert(!text().includes("New payment request") && !text().includes("once the contract is in force"), text().slice(0, 300));
});

/** I-58: the request form opened by address during negotiation shows no form. */
test("i58_payment_form_is_not_offered_before_execution", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /grants/3": OVERVIEW }, sent), "/app/grants/3/payments/new");
  await new Promise((r) => setTimeout(r, 20));
  assert(fakeDocument.getElementById("pay-form") === null, "no form");
  assert(text().includes("once the contract is in force"), text().slice(0, 300));
});

/** I-58, R-NF-03: in execution the form picks a milestone the cell names and a licence from the list, never free text. */
test("i58_payment_form_picks_milestones_and_licences_from_lists", async () => {
  prepare();
  const sent: Sent[] = [];
  const running = { ...OVERVIEW, state: "IN_EXECUTION", milestones: [MILESTONE] };
  await mountPostGrant(env({ "GET /grants/3": running }, sent), "/app/grants/3/payments/new");
  await new Promise((r) => setTimeout(r, 20));
  const ms = fakeDocument.getElementById("pay-milestone-1");
  const lic = fakeDocument.getElementById("pay-licence-1");
  assert(ms?.localName === "select", "the milestone is a select");
  assert(lic?.localName === "select", "the licence is a select");
  assert(ms.children.map((c) => c.getAttribute("value")).join(",") === "9", "the cell's milestone");
  assert(lic.children.map((c) => c.getAttribute("value")).join(",") === ",CC-BY-4.0,CC-BY-SA-4.0,CC0-1.0,MIT,Apache-2.0,_other", "the licence list and Other");
});

/** I-58: in execution with no milestone named, the form says so instead of asking for a number. */
test("i58_payment_form_without_milestones_asks_for_no_number", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /grants/3": { ...OVERVIEW, state: "IN_EXECUTION" } }, sent), "/app/grants/3/payments/new");
  await new Promise((r) => setTimeout(r, 20));
  assert(fakeDocument.getElementById("pay-form") === null, "no form");
  assert(text().includes("no milestone to claim yet"), text().slice(0, 300));
});

/** R-NF-03: Operations, reached only after activation, carries no onboarding prompt about org roles. */
test("r_nf_03_operations_page_has_no_stale_onboarding_prompt", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /me/payment-queue": [] }, sent), "/app/operations");
  await new Promise((r) => setTimeout(r, 20));
  assert(text().length > 0, "the page rendered");
  assert(!text().includes("Org roles must be assigned") && !text().includes("onboarding"), text().slice(0, 400));
});

/** R-RP-03, R-NF-04: the operations page links each reporting programme by name and offers no number box; with none it says so. */
test("r_rp_03_operations_links_report_programmes_by_name_without_a_number_box", async () => {
  prepare();
  const sent: Sent[] = [];
  await mountPostGrant(env({ "GET /me/payment-queue": [], "GET /me/report-programmes": [{ id: "1", name: "Sunrise" }] }, sent), "/app/operations");
  await new Promise((r) => setTimeout(r, 20));
  const reports = fakeDocument.getElementById("ops-reports") as FakeElement | null;
  assert(reports !== null, "the reports section");
  const links = reports?.getElementsByTagName("a") ?? [];
  assert(links.length === 1 && links[0]?.getAttribute("href") === "/app/programmes/1/reports", "one link to the programme's reports");
  assert((links[0]?.textContent ?? "").includes("Sunrise"), "named, not numbered");
  assert(fakeDocument.body.getElementsByTagName("input").length === 0, "no text box");
  prepare();
  await mountPostGrant(env({ "GET /me/payment-queue": [], "GET /me/report-programmes": [] }, sent), "/app/operations");
  await new Promise((r) => setTimeout(r, 20));
  assert(fakeDocument.getElementById("ops-reports-no-programme") !== null, "the empty state");
});
