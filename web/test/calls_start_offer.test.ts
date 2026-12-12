// What the page of an open call offers (`calls/call.ts` `startOffer`;
// J4, SoD-03, registry NEW_APPLICANT). Every value here is synthetic.

import { glance, startOffer } from "../src/calls/call.js";
import type { CallDetail } from "../src/applicant/wire.js";
import { asFake, freshDom } from "./support/fakedom.js";
import type { MyRoles, RoleBinding } from "../src/home/model.js";
import { assert, eq, test } from "./support/harness.js";

function roles(bindings: readonly RoleBinding[], extra: Partial<Pick<MyRoles, "tenantAdmin" | "signatories">> = {}): MyRoles {
  return {
    tenantAdmin: extra.tenantAdmin ?? false,
    roles: bindings,
    titles: new Map(),
    rounds: [],
    drafts: new Set(),
    signatories: extra.signatories ?? [],
    names: new Map(),
  } as MyRoles;
}

const lead = (proposal: string, call: string): RoleBinding => ({ role: "applicant", programme: "5", proposal, calls: [call] });
const staff = (role: RoleBinding["role"]): RoleBinding => ({ role, programme: "5", proposal: null, calls: ["1"] });

/** J4: a person with no role starts a proposal; so does a lead with a proposal in another call only. */
test("r_nf_03_call_page_offers_a_start_to_a_new_applicant", () => {
  eq(startOffer(roles([]), "1"), { kind: "start" }, "no role");
  eq(startOffer(roles([lead("1002", "2")]), "1"), { kind: "start" }, "a proposal in another call");
  eq(startOffer(null, "1"), { kind: "start" }, "unknown roles: the cell decides");
});

/** J4: a person with a proposal in this call opens it instead of starting another. */
test("r_nf_03_call_page_opens_the_own_proposal_in_this_call", () => {
  eq(startOffer(roles([lead("1002", "1")]), "1"), { kind: "open", proposal: "1002" }, "the lead");
  eq(startOffer(roles([{ role: "applicant_team_member", programme: "5", proposal: "1003", calls: ["1"] }]), "1"), { kind: "open", proposal: "1003" }, "a team member");
});

/** SoD-03, NEW_APPLICANT: staff and tenant-wide roles are offered no start, since the cell refuses them. */
test("r_nf_03_call_page_offers_staff_no_start", () => {
  eq(startOffer(roles([staff("fstp_coordinator")]), "1"), { kind: "none" }, "the coordinator");
  eq(startOffer(roles([staff("programme_manager")]), "1"), { kind: "none" }, "the programme manager");
  eq(startOffer(roles([], { tenantAdmin: true }), "1"), { kind: "none" }, "a tenant admin");
  eq(startOffer(roles([], { signatories: ["financial_signatory"] }), "1"), { kind: "none" }, "a signatory");
});

const CALL: CallDetail = {
  call: "1",
  title: "Spring call",
  deadline: { rfc3339: "2026-10-29T11:00:00Z", ms: Date.UTC(2026, 9, 29, 11) },
  zone: "Europe/Brussels",
  currency: "EUR",
  amounts: { budget: "400000.00", grant_min: "5000.00" },
  open: true,
};

/** R-NF-04, J4: the key facts are rows of label and value: the deadline with its instant and zone, then each amount in euros. */
test("r_nf_04_call_key_facts_are_rows_in_words", () => {
  freshDom();
  const dl = asFake(glance(CALL));
  eq([dl.localName, dl.getAttribute("id")], ["dl", "call-amounts"], "one facts list");
  eq(dl.getElementsByTagName("dt").map((d) => d.textContent), ["Deadline", "Call budget", "Smallest grant"], "the labels in order");
  const deadline = dl.getElementsByTagName("dd")[0];
  eq(deadline?.getAttribute("id"), "call-deadline", "the deadline value keeps its hook");
  eq(deadline?.getElementsByTagName("time")[0]?.getAttribute("datetime"), "2026-10-29T11:00:00Z", "the instant");
  assert((deadline?.textContent ?? "").includes("Europe/Brussels"), "the zone");
  eq(dl.getElementsByTagName("dd")[1]?.textContent, "€400,000", "the budget in euros");
});

/** R-NF-04: a call with only its budget shows two rows; an amount the call does not set is left out. */
test("r_nf_04_call_key_facts_leave_out_unset_amounts", () => {
  freshDom();
  const dl = asFake(glance({ ...CALL, amounts: { budget: "1.00" } }));
  eq(dl.getElementsByTagName("dt").length, 2, "deadline and budget");
  assert(!(dl.textContent ?? "").includes("Largest grant"), "no unset amount");
});
