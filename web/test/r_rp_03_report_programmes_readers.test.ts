// Which callers the operations page asks for `report.programmes` (R-RP-03).
// The cell admits the programme manager, the auditor and the Financial
// signatory (`REPORT_READERS` in `fstp-access`). The UI audit of
// 2026-12-11 found the page asking for every caller, so the contract
// signatory, the finance approver, the payment releaser and the reviewer
// each got a 403 at load. Every person is synthetic.

import type { MyRoles, RoleName, SignatoryName } from "../src/home/model.js";
import { readsReportProgrammes } from "../src/operations/pages.js";
import { eq, test } from "./support/harness.js";

function rolesOf(role: RoleName | null, signatories: readonly SignatoryName[] = []): MyRoles {
  return {
    tenantAdmin: false,
    roles: role === null ? [] : [{ role, programme: "1", proposal: null, calls: [] }],
    titles: new Map(),
    rounds: [],
    drafts: new Set(),
    signatories,
    names: new Map(),
  };
}

/** R-RP-03: the three report readers ask for their report programmes. */
test("r_rp_03_report_readers_ask_for_report_programmes", () => {
  eq(readsReportProgrammes(rolesOf("programme_manager")), true, "the programme manager");
  eq(readsReportProgrammes(rolesOf("auditor")), true, "the auditor");
  eq(readsReportProgrammes(rolesOf(null, ["financial_signatory"])), true, "the Financial signatory");
});

/** R-RP-03: the other Operations roles and the reviewer never ask, so the cell refuses nothing at load. */
test("r_rp_03_other_roles_do_not_ask_for_report_programmes", () => {
  for (const role of ["contract_signatory", "finance_approver", "payment_releaser", "committee_member"] as const) {
    eq(readsReportProgrammes(rolesOf(role)), false, role);
  }
  eq(readsReportProgrammes(rolesOf(null, ["legal_signatory"])), false, "the Legal signatory");
  eq(readsReportProgrammes(rolesOf(null)), false, "a caller with no role");
});

/** R-RP-03, I-86: when the roles are unknown the page still asks, and the cell decides. */
test("r_rp_03_unknown_roles_ask_for_report_programmes", () => {
  eq(readsReportProgrammes(null), true, "roles unknown");
});
