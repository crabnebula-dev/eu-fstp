// The setup gate of ADR-021 as the pages see it: a refusal under the
// rule `ADR-021` is the organisation still being set up, and every page
// that meets it says so in the same plain words. Every value here is
// synthetic.

import { APPLICANT_LABELS } from "../src/applicant/messages.en.js";
import { failureText } from "../src/applicant/ui.js";
import { CALLS_LABELS } from "../src/calls/messages.en.js";
import { SETUP_NOTICE, SETUP_RULE, isSetupRefusal } from "../src/core/setup.js";
import { CATALOGUE } from "../src/creator/messages.en.js";
import { siteLinks } from "../src/auth/sitenav.js";
import { HOME_LABELS } from "../src/home/messages.en.js";
import { navOf, readMyRoles } from "../src/home/model.js";
import { readRoles } from "../src/home/session.js";
import { rolesHeld } from "../src/site/pages.js";
import { SITE_LABELS } from "../src/site/messages.en.js";
import { freshDom } from "./support/fakedom.js";
import type { ApiClient, ApiOutcome } from "../src/core/api.js";
import { assert, eq, test } from "./support/harness.js";

/** ADR-021: the rule the cell names, and only a `refused` code with it, is the setup gate. */
test("adr021_setup_refusal_is_the_rule_adr_021", () => {
  eq(SETUP_RULE, "ADR-021", "the rule of fstp_access::SETUP_RULE");
  assert(isSetupRefusal("refused", "ADR-021"), "the gate's refusal");
  for (const [code, rule] of [
    ["refused", "SoD-18"],
    ["refused", null],
    ["refused", ""],
    ["unauthenticated", "ADR-021"],
    ["not_found", "ADR-021"],
  ] as const) {
    assert(!isSetupRefusal(code, rule), `${code} ${String(rule)} is not the gate`);
  }
});

/** ADR-021: the home page, the open-calls page and every refusal text say the same plain notice. */
test("adr021_every_page_shows_the_same_setup_notice", () => {
  eq(HOME_LABELS["home.setup_notice"], SETUP_NOTICE, "the home page notice");
  eq(CALLS_LABELS["calls.list.setup"], SETUP_NOTICE, "the open-calls page notice");
  eq(APPLICANT_LABELS["error.setup"], SETUP_NOTICE, "the applicant pages' refusal text");
  eq(CATALOGUE.labels["outcome.setup"], SETUP_NOTICE, "the creator pages' refusal text");
  assert(!SETUP_NOTICE.includes(SETUP_RULE), "the notice names no rule id");
  eq(
    String(failureText({ kind: "refused", code: "refused", rule: SETUP_RULE })),
    SETUP_NOTICE,
    "a refused read under ADR-021 shows the notice",
  );
});

/**
 * ADR-021: before activation a tenant admin's navigation, in the app and
 * on the account page alike, offers Home, the onboarding pages, the
 * approvals and Account alone, since the cell refuses every other page.
 */
test("adr021_setup_navigation_offers_the_onboarding_pages_alone", () => {
  const admin = readMyRoles({ tenant_admin: true, roles: [], calls: [], rounds: [], drafts: [], signatories: [] });
  assert(admin !== null, "the admin's me.roles reply reads");
  const app = navOf(admin, false, true).map((l) => `${l.kind} ${l.href}`);
  const account = siteLinks({ tenantAdmin: true, staff: new Set(), signatories: [], setup: true }).map(
    (l) => `${l.kind} ${l.href}`,
  );
  eq(app, account, "the app and the account page give the same setup navigation");
  eq(
    app,
    ["home /app/", "onboarding /app/admin/onboarding/summary", "approvals /app/admin/approvals", "account /auth/account"],
    "only the pages the setup gate admits",
  );
  const active = navOf(admin).map((l) => l.kind);
  for (const kind of ["creator", "proposals", "grants", "calls"]) {
    assert(active.includes(kind as never), `${kind} returns once the organisation is active`);
  }
});

/** A client that answers each operation by path, and throws for any other. */
function answering(replies: Readonly<Record<string, ApiOutcome>>): ApiClient & { readonly asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    async call(op, _params, _body, validate): Promise<ApiOutcome> {
      asked.push(op.path);
      const r = replies[op.path];
      if (r === undefined) {
        throw new Error(`unexpected ${op.path}`);
      }
      return r.kind === "done" && !validate(r.body) ? { kind: "failed", reason: "invalid_response" } : r;
    },
  };
}

const GATE: ApiOutcome = { kind: "refused", code: "refused", rule: SETUP_RULE };
const NO_SESSION: ApiOutcome = { kind: "refused", code: "unauthenticated", rule: "actor" };

/** ADR-021, SA-09 rule 2: a visitor with no session that meets the gate is signed out, so the shell sends them to sign in. */
test("adr021_sa09_gate_refusal_without_a_session_is_signed_out", async () => {
  const api = answering({ "/me/roles": GATE, "/me/sessions": NO_SESSION });
  eq((await readRoles(api)).kind, "signed_out", "no session goes to sign in");
  eq(api.asked, ["/me/roles", "/me/sessions"], "the sessions read tells them apart");
});

/** ADR-021: an account the gate holds back still sees the setup notice. */
test("adr021_gate_refusal_with_a_session_is_setting_up", async () => {
  const api = answering({ "/me/roles": GATE, "/me/sessions": { kind: "done", body: [] } });
  eq((await readRoles(api)).kind, "setting_up", "a signed-in account sees the notice");
});

/** ADR-021: a failed sessions read keeps the notice, since the cell still refuses what the gate refuses. */
test("adr021_gate_refusal_with_a_failed_sessions_read_is_setting_up", async () => {
  const api = answering({ "/me/roles": GATE, "/me/sessions": { kind: "failed", reason: "network" } });
  eq((await readRoles(api)).kind, "setting_up", "only a refusal for no session signs out");
});

/** R-LG-04, SA-09 rule 2: a plain refusal for no session signs out without a second read. */
test("r_lg_04_unauthenticated_roles_read_is_signed_out", async () => {
  const api = answering({ "/me/roles": NO_SESSION });
  eq((await readRoles(api)).kind, "signed_out", "no session");
  eq(api.asked, ["/me/roles"], "one read");
});

/** ADR-021: the profile of an account the gate holds back shows the setup notice in "Roles held", not a failure. */
test("adr021_profile_roles_show_the_setup_notice", () => {
  freshDom();
  eq(textOf(rolesHeld({ kind: "setting_up" })), SETUP_NOTICE, "held back by the gate");
  eq(textOf(rolesHeld({ kind: "failed" })), SITE_LABELS["me.failed"], "a failed read");
  const none = readMyRoles({ tenant_admin: false, roles: [], calls: [], rounds: [], drafts: [], signatories: [] });
  assert(none !== null, "an empty me.roles reply reads");
  eq(
    textOf(rolesHeld({ kind: "roles", roles: none, setup: false })),
    SITE_LABELS["me.profile.roles.none"],
    "an account with no role",
  );
});

function textOf(c: unknown): string {
  return typeof c === "object" && c !== null && "textContent" in c ? String(c.textContent) : String(c);
}
