// R-NF-04, SA-11: the onboarding pages name people by display name, "You"
// for the signed-in admin, or plain words. They never show an account
// number or a pseudonymous handle such as "person-51600".

import type { ActivationView, AdminRow, SignatoryRow } from "../src/onboarding/model.js";
import { namesOf, personName } from "../src/onboarding/pages/people.js";
import { stateText } from "../src/onboarding/pages/signatories.js";
import { holderRows, holdersLine } from "../src/onboarding/pages/summary.js";
import { assert, eq, test } from "./support/harness.js";

const ME: AdminRow = { account: "51600", handle: "person-51600", verified: true, current: true };
const OTHER: AdminRow = { account: "51601", handle: "person-51601", verified: true, current: false };
const ADMINS = [ME, OTHER] as const;
const NAMES = new Map([["51601", "Synthetic Admin Two"]]);

const holder = (account: string, role: SignatoryRow["role"]): SignatoryRow => ({ account, role, handle: `person-${account}` });

const active = (requestedBy: string, approvedBy: string): ActivationView => ({
  state: "active", request: "9", requestedBy, approvedBy, completed: true,
});

/** No account number and no handle in `text`. */
function noIds(text: string, what: string): void {
  assert(!/\b5160\d\b|person-|member-/.test(text), `${what}: no id or handle in ${JSON.stringify(text)}`);
}

/** R-NF-04: one holder of both roles reads as one sentence, by "You" or by name. */
test("r_nf_04_onboarding_signatories_read_as_one_holder_of_both_roles", () => {
  const mine = holdersLine([holder("51600", "financial_signatory"), holder("51600", "legal_signatory")], ADMINS, NAMES);
  eq(mine, "You hold both signatory roles.", "the signed-in admin");
  const theirs = holdersLine([holder("51601", "financial_signatory"), holder("51601", "legal_signatory")], ADMINS, NAMES);
  eq(theirs, "Synthetic Admin Two holds both signatory roles.", "by display name");
  const unnamed = holdersLine([holder("51601", "financial_signatory"), holder("51601", "legal_signatory")], ADMINS, new Map());
  eq(unnamed, "Another administrator holds both signatory roles.", "an admin without a name");
  for (const s of [mine, theirs, unnamed]) noIds(s, "both roles");
});

/** R-NF-04: two holders read role by role; a holder outside the admins, without a name, is "Another person". */
test("r_nf_04_onboarding_signatories_name_each_role_holder", () => {
  const line = holdersLine([holder("51600", "financial_signatory"), holder("51699", "legal_signatory")], ADMINS, NAMES);
  eq(line, "Financial signatory: You. Legal signatory: A team member.", "each role");
  noIds(line, "two holders");
  eq(holdersLine([holder("51600", "financial_signatory")], ADMINS, NAMES), "Still needs: Legal signatory.", "a missing role");
});

/** R-NF-04: the activation sentence names both people, falling back to the first and the second administrator. */
test("r_nf_04_onboarding_activation_names_the_requester_and_approver", () => {
  eq(String(stateText(active("51601", "51600"), ADMINS, NAMES)),
    "The organisation is active. Synthetic Admin Two requested it and you approved it.", "by name and you");
  const unnamed = String(stateText(active("51601", "51602"), ADMINS, new Map()));
  eq(unnamed, "The organisation is active. The first administrator requested it and the second administrator approved it.", "fallbacks");
  noIds(unnamed, "activation");
  eq(String(stateText(active("51601", "51600"), ADMINS, NAMES, true)),
    "Synthetic Admin Two requested activation and you approved it.", "under a heading that says it is active");
  eq(String(personName(null, ADMINS, NAMES, "second_admin", false)), "the second administrator", "no account at all");
});

/** SA-11: names come from `admin.members`, trimmed, with blank and missing names left out; a malformed reply gives none. */
test("r_nf_04_onboarding_reads_display_names_from_members", () => {
  const member = (account: string, display_name: string | null) => ({ account, display_name, email: null, tenant_admin: true, roles: [] });
  const names = namesOf({ actions: [], members: [member("1", " Synthetic One "), member("2", "  "), member("3", null)] });
  eq([...names], [["1", "Synthetic One"]], "trimmed, blank and missing left out");
  eq(namesOf({ members: [] }).size, 0, "a reply of another shape gives no names");
});

/**
 * R-NF-04: the signatory card of the complete page names the holder in a
 * row: one "Financial and legal signatory" row when one person holds
 * both, "You" for the caller, the name, else "A team member".
 */
test("r_nf_04_onboarding_signatory_rows_name_the_holder", () => {
  const both = (account: string) => [holder(account, "financial_signatory"), holder(account, "legal_signatory")];
  eq(holderRows(both("51600"), ADMINS, NAMES), [{ label: "Financial and legal signatory", value: "You" }], "the caller");
  eq(holderRows(both("51601"), ADMINS, NAMES), [{ label: "Financial and legal signatory", value: "Synthetic Admin Two" }], "by name");
  eq(holderRows(both("333312"), ADMINS, NAMES), [{ label: "Financial and legal signatory", value: "A team member" }], "no name");
  const split = holderRows([holder("51600", "financial_signatory"), holder("51601", "legal_signatory")], ADMINS, NAMES);
  eq(split, [{ label: "Financial signatory", value: "You" }, { label: "Legal signatory", value: "Synthetic Admin Two" }], "one row per role");
  eq(holderRows([holder("51601", "legal_signatory")], ADMINS, NAMES)[0], { label: "Financial signatory", value: "Not assigned" }, "a role nobody holds");
  eq(holderRows([], ADMINS, NAMES).map((r) => r.value), ["Not assigned", "Not assigned"], "no holders");
  for (const r of [...holderRows(both("333312"), ADMINS, new Map()), ...split]) noIds(r.value, r.label);
});

/** R-NF-04: a member without a display name is named by the email the members page shows. */
test("r_nf_04_onboarding_names_fall_back_to_the_member_email", () => {
  const reply = { actions: [], members: [
    { account: "1", display_name: "  Ada  ", email: "ada@e2e.invalid", tenant_admin: true, roles: [] },
    { account: "2", display_name: null, email: "two@e2e.invalid", tenant_admin: true, roles: [] },
    { account: "3", display_name: " ", email: null, tenant_admin: false, roles: [] },
  ] };
  const names = namesOf(reply);
  eq(names.get("1"), "Ada", "the display name first, trimmed");
  eq(names.get("2"), "two@e2e.invalid", "else the email");
  eq(names.has("3"), false, "neither: left out");
  eq(namesOf({ nope: true }).size, 0, "a malformed reply names nobody");
});
