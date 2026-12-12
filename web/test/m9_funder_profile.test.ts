// The funder profile panel of the funder reports page (M9 finish;
// R-RP-01, I-44, I-69). The panel names the pinned profile, its version,
// file hash, outputs and visibility elements, or says that none is pinned.

import type { ApiClient, ApiOutcome, OperationRef } from "../src/core/api.js";
import { VALIDATORS } from "../src/gen/api.js";
import { mountPostGrant } from "../src/grant/routes.js";
import { decodeFunderProfile } from "../src/operations/profile.js";
import { callChoices, generateBody, generatorKinds } from "../src/operations/pages.js";
import type { PageEnv } from "../src/reviewer/kit.js";
import { readMyRoles, workOf } from "../src/home/model.js";
import { fakeDocument, freshDom, FakeElement } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

const g = globalThis as unknown as Record<string, unknown>;

const HE = {
  programme: "1",
  profile: {
    id: "horizon-europe",
    version: "1",
    digest: "ab".repeat(32),
    outputs: ["call_publication_record", "open_call_package", "periodic_reporting_data", "audit_file", "deliverable_draft"],
    visibility_elements: ["acknowledgement", "emblem"],
  },
  // 2026-01-01 to 2027-06-30, report due by 2027-08-31 (UTC microseconds).
  reporting_periods: [{ period: "1", start: "1767225600000000", end: "1814400000000000", deadline: "1819756800000000" }],
};

/** R-RP-01: the generated validator and the decoder accept the cell's reply, and refuse other shapes. */
test("r_rp_01_funder_profile_view_validates_and_decodes", () => {
  const check = VALIDATORS["programme.funder_profile.view"];
  assert(check?.(HE) === true, "the generated validator accepts the view");
  assert(check?.({ programme: "1", profile: null, reporting_periods: [] }) === true, "and the view of no pinned profile");
  eq(decodeFunderProfile(HE)?.profile?.visibility, ["acknowledgement", "emblem"], "the keys");
  eq(decodeFunderProfile({ programme: "1", profile: null, reporting_periods: [] })?.profile, null, "no profile");
  assert(decodeFunderProfile({ ...HE, profile: { ...HE.profile, outputs: ["portal_upload"] } }) === null, "an unknown output is refused");
  assert(decodeFunderProfile({ ...HE, profile: { ...HE.profile, digest: "AB" } }) === null, "a malformed digest is refused");
});

function env(replies: Readonly<Record<string, unknown>>): PageEnv {
  const api: ApiClient = {
    async call(op: OperationRef, params, _body, validate): Promise<ApiOutcome> {
      let path = op.path;
      for (const [k, v] of Object.entries(params)) {
        path = path.replace(`{${k}}`, v);
      }
      const r = replies[`${op.method} ${path}`];
      if (r === undefined) {
        return { kind: "refused", code: "refused", rule: "R-AC-01" };
      }
      return validate(r) ? { kind: "done", body: r } : { kind: "failed", reason: "invalid_response" };
    },
  };
  return { api, root: fakeDocument.body as unknown as HTMLElement, navigate: () => undefined };
}

function prepare(path: string): void {
  freshDom();
  for (const n of ["HTMLSelectElement", "HTMLFormElement", "HTMLButtonElement", "HTMLTextAreaElement", "HTMLInputElement"]) {
    g[n] = FakeElement;
  }
  g["location"] = { protocol: "http:", hostname: "cell.localhost", port: "8650", pathname: path };
}

const settle = (): Promise<void> => new Promise((r) => setTimeout(r, 20));

/** R-RP-01, I-69: the reports page shows the pinned profile and its visibility elements. */
test("r_rp_01_reports_page_shows_the_pinned_funder_profile", async () => {
  prepare("/app/programmes/1/reports");
  await mountPostGrant(env({ "GET /programmes/1/reports": [], "GET /programmes/1/funder-profile": HE }), "/app/programmes/1/reports");
  await settle();
  const text = fakeDocument.body.textContent ?? "";
  assert(text.includes("the Horizon Europe FSTP funder profile, version 1") && !text.includes("horizon-europe"), text.slice(0, 900));
  assert(text.includes("acknowledgement, emblem"), "the visibility elements");
  assert(!/pending|TODO|support/i.test(text), `no placeholder or dead support text: ${text.slice(0, 900)}`);
  const kinds = fakeDocument.body.descendants().filter((e) => e.getAttribute("data-kind") !== null);
  eq(kinds.length, 5, "the five outputs");
});

/** R-RP-01: a programme with no shipped profile says so, and a refused read leaves one line. */
test("r_rp_01_reports_page_says_when_no_profile_is_pinned", async () => {
  prepare("/app/programmes/1/reports");
  await mountPostGrant(env({ "GET /programmes/1/reports": [], "GET /programmes/1/funder-profile": { programme: "1", profile: null, reporting_periods: [] } }), "/app/programmes/1/reports");
  await settle();
  assert(fakeDocument.getElementById("ops-profile-none") !== null, "the no-profile line");
  prepare("/app/programmes/1/reports");
  await mountPostGrant(env({ "GET /programmes/1/reports": [] }), "/app/programmes/1/reports");
  await settle();
  assert(fakeDocument.getElementById("ops-profile-unread") !== null, "the unread line");
  assert(fakeDocument.getElementById("ops-reports-none") !== null, "the page still shows its reports");
});

/** R-RP-01 (Daniel, 2026-11-15 late): the read-only profile page of a programme shows the pinned profile and no action. */
test("r_rp_01_profile_page_is_read_only", async () => {
  prepare("/app/programmes/1/funder-profile");
  const mounted = await mountPostGrant(env({ "GET /programmes/1/funder-profile": HE }), "/app/programmes/1/funder-profile");
  await settle();
  assert(mounted, "the page has a route");
  assert(fakeDocument.getElementById("ops-profile-read-only") !== null, "the read-only note");
  assert(fakeDocument.getElementById("ops-profile-pinned") !== null, "the pinned profile");
  const main = fakeDocument.body.getElementsByTagName("main")[0];
  assert(main !== undefined, "the profile has a main landmark");
  const actions = main.descendants().filter((e) => e.tagName === "BUTTON" || e.tagName === "FORM");
  eq(actions.length, 0, "nothing that changes it");
});

/** R-RP-01 (Daniel, 2026-11-15 late): every programme staff role, and a tenant admin, is linked to the profile page; a Receiving role is not. */
test("r_rp_01_home_links_programme_staff_to_the_funder_profile", () => {
  const staff = readMyRoles({
    tenant_admin: false,
    roles: [
      { role: "irc_member", programme: "3", calls: [] },
      { role: "applicant", programme: "4", proposal: "1001", calls: ["9"] },
    ],
    calls: [],
    rounds: [],
    drafts: [],
    signatories: [],
  });
  assert(staff !== null, "the roles decode");
  const hrefs = workOf(staff, [], (c) => c, (p) => p).items.map((i) => i.href);
  assert(hrefs.includes("/app/programmes/3/funder-profile"), hrefs.join(" "));
  assert(!hrefs.includes("/app/programmes/4/funder-profile"), "no link from a Receiving binding");
  const admin = readMyRoles({ tenant_admin: true, roles: [], calls: [], rounds: [], drafts: [], signatories: [] });
  assert(admin !== null, "the admin roles decode");
  const adminHrefs = workOf(admin, [], (c) => c, (p) => p, ["2"]).items.map((i) => i.href);
  assert(adminHrefs.includes("/app/programmes/2/funder-profile"), adminHrefs.join(" "));
});

/** P-57 (Daniel, 2026-11-15 late): the panel lists each reporting period with its last day and report deadline, and the decoder refuses a malformed period. */
test("r_rp_01_p57_profile_panel_lists_the_reporting_periods", async () => {
  eq(decodeFunderProfile(HE)?.periods.length, 1, "one period");
  assert(decodeFunderProfile({ ...HE, reporting_periods: [{ period: "1", start: "-1", end: "1", deadline: "1" }] }) === null, "a negative instant is refused");
  assert(decodeFunderProfile({ ...HE, reporting_periods: [{ period: "1", start: "1", end: "1", deadline: "1", extra: "1" }] }) === null, "an extra member is refused");
  assert(decodeFunderProfile({ programme: "1", profile: null }) === null, "the periods are required");
  prepare("/app/programmes/1/funder-profile");
  await mountPostGrant(env({ "GET /programmes/1/funder-profile": HE }), "/app/programmes/1/funder-profile");
  await settle();
  const text = fakeDocument.body.textContent ?? "";
  assert(text.includes("30 June 2027") && text.includes("31 August 2027") && !text.includes("2027-06-30"), text.slice(0, 900));
  assert(fakeDocument.getElementById("ops-profile-periods") !== null, "the periods table");
});

function rolesWith(roles: readonly Record<string, unknown>[], calls: readonly Record<string, unknown>[]): ReturnType<typeof readMyRoles> {
  return readMyRoles({ tenant_admin: false, roles, calls, rounds: [], drafts: [], signatories: [] });
}

/** R-RP-01, R-NF-04: the calls a report can cover are the caller's calls in the programme, by title, never by number. */
test("r_rp_01_report_call_choices_are_titled_calls_of_the_programme", () => {
  const roles = rolesWith(
    [
      { role: "programme_manager", programme: "1", calls: ["12", "3"] },
      { role: "programme_manager", programme: "2", calls: ["5"] },
      { role: "fstp_coordinator", programme: "1", calls: ["3"] },
    ],
    [{ call: "3", title: "Spring call" }, { call: "12", title: "Autumn call" }, { call: "5", title: "Other programme" }],
  );
  eq(callChoices(roles, "1"), [{ call: "3", title: "Spring call" }, { call: "12", title: "Autumn call" }], "id order, each once, this programme only");
  eq(callChoices(null, "1"), [], "no roles, no calls");
  const untitled = rolesWith([{ role: "programme_manager", programme: "1", calls: ["7"] }], []);
  eq(callChoices(untitled, "1"), [], "a call with no title is left out");
});

/** R-RP-01: the generator offers only the profile's outputs that have a call or a period to cover. */
test("r_rp_01_generator_offers_only_kinds_it_can_cover", () => {
  const view = decodeFunderProfile(HE);
  const calls = [{ call: "3", title: "Spring call" }];
  eq(generatorKinds(view, calls), HE.profile.outputs, "every output with a call and a period");
  eq(generatorKinds(view, []), ["periodic_reporting_data"], "no call: the periodic data alone");
  eq(generatorKinds(decodeFunderProfile({ ...HE, reporting_periods: [] }), []), [], "neither: nothing");
  eq(generatorKinds(decodeFunderProfile({ programme: "1", profile: null, reporting_periods: [] }), calls), [], "no profile: nothing");
  eq(generatorKinds(null, calls), [], "an unread profile: nothing");
});

/** R-RP-01: the request names the period for the periodic data and the call for every other kind, and refuses a missing choice. */
test("r_rp_01_generate_body_names_the_call_or_the_period", () => {
  eq(generateBody("periodic_reporting_data", "3", "1"), { kind: "periodic_reporting_data", period: "1" }, "the period");
  eq(generateBody("audit_file", "3", "1"), { kind: "audit_file", call: "3" }, "the call");
  eq(generateBody("audit_file", "", "1"), null, "no call chosen");
  eq(generateBody("periodic_reporting_data", "3", "x"), null, "a period that is not an id");
});

/** R-RP-01, R-NF-04: the generator has selects only, its period in words, and the made reports show kind, cover and state in words. */
test("r_rp_01_reports_page_generator_has_no_free_text", async () => {
  prepare("/app/programmes/1/reports");
  const made = [
    { report: "41", kind: "audit_file", call: null, programme: "1", document: "cd".repeat(32), template: "horizon-europe/audit_file/1", generated_by_me: true, approved: false },
  ];
  await mountPostGrant(env({ "GET /programmes/1/reports": made, "GET /programmes/1/funder-profile": HE }), "/app/programmes/1/reports");
  await settle();
  const form = fakeDocument.getElementById("ops-gen-form") as FakeElement | null;
  assert(form !== null, "the generator");
  eq(form?.getElementsByTagName("input").length, 0, "no text input");
  eq(form?.getElementsByTagName("select").length, 3, "kind, call and period selects");
  const period = fakeDocument.getElementById("ops-gen-period") as FakeElement | null;
  eq(period?.getElementsByTagName("option").map((o) => o.textContent), ["Period 1, to 30 June 2027"], "the period in words");
  const row = (fakeDocument.getElementById("ops-reports-table") as FakeElement | null)?.children[0];
  eq(row?.getAttribute("data-approved"), "false", "the made report");
  const text = row?.textContent ?? "";
  assert(text.includes("Audit file") && text.includes("Draft") && text.includes("whole programme"), text);
  assert(!text.includes("cdcd") && !text.includes("horizon-europe/") && !text.includes("41"), "no hash, template or id");
});
