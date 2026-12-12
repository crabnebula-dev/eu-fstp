// R-TN-01: the DNS records of the sending domain, one per row. A row shows
// a value only when the check observed one, never an instruction, and
// per-record pills only when the check returned per-record results.
import { h } from "../src/core/dom.js";
import { instructionsText, readRecords, recordList, shownRecords, validDomain } from "../src/onboarding/pages/domain.js";
import { asFake, freshDom, type FakeElement } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

const rows = (list: FakeElement): FakeElement[] => list.descendants().filter((el) => el.hasAttribute("data-record"));
const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

test("r_tn_01_domain_names_are_checked_before_any_record_is_shown", () => {
  for (const bad of ["", "example", "bad..example", "https://calls.example", "1.2.3.4", "-bad.example", "Calls.Example.org"]) {
    assert(!validDomain(bad), `${bad} is refused`);
  }
  assert(validDomain("calls.example.org"), "a subdomain is accepted");
  assert(validDomain("a".repeat(63) + ".example.org"), "a 63-byte label is accepted");
  assert(!validDomain("a".repeat(64) + ".example.org"), "a 64-byte label is refused");
});

test("r_tn_01_records_without_results_show_names_and_no_value_or_pill", () => {
  freshDom();
  const list = asFake(recordList("calls.example.org", "relay2026", null, h("p"), h("p")));
  eq(rows(list).map((r) => r.getAttribute("data-record")), ["spf", "dkim", "dmarc"], "one row per record");
  eq(rows(list).map((r) => r.getAttribute("data-result")), [null, null, null], "no result before a check");
  eq(list.getElementsByTagName("code").map((c) => c.textContent), ["calls.example.org", "relay2026._domainkey.calls.example.org", "_dmarc.calls.example.org"], "exact record names");
  eq(list.descendants().filter((el) => (el.getAttribute("class") ?? "").includes("ui-badge")).length, 0, "no per-record pill");
  assert(!list.textContent.includes("Value"), "no value field when the value is unknown");
  assert(!/Get the|Ask your/.test(list.textContent), "no instruction where a value belongs");
  eq(list.getElementsByTagName("wbr").length, 2 + 4 + 3, "record names break only after their dots");
});

test("r_tn_01_records_drop_a_row_whose_name_and_value_are_unknown", () => {
  freshDom();
  eq(shownRecords("calls.example.org", null, null), ["spf", "dmarc"], "no DKIM row without a selector");
  const list = asFake(recordList("calls.example.org", null, null, h("p"), h("p")));
  eq(rows(list).map((r) => r.getAttribute("data-record")), ["spf", "dmarc"], "DKIM row left out");
  const observed = { spf: { status: "found", observed: [] }, dkim: { status: "found", observed: ["p=key"] }, dmarc: { status: "not_found", observed: [] } };
  const results = readRecords({ dns_records: observed });
  assert(results !== null, "per-record results decode");
  eq(shownRecords("calls.example.org", null, results), ["spf", "dkim", "dmarc"], "an observed DKIM value brings its row back");
});

test("r_tn_01_per_record_results_show_pills_and_copyable_found_values", async () => {
  freshDom();
  const results = readRecords({ dns_records: {
    spf: { status: "wrong_value", observed: ["v=spf1 -all"] },
    dkim: { status: "unchecked", observed: [] },
    dmarc: { status: "found", observed: ["v=DMARC1; p=reject"] },
  } });
  assert(results !== null, "decoded");
  const status = h("p");
  const list = asFake(recordList("calls.example.org", "mailkey", results, h("p"), status));
  eq(rows(list).map((r) => r.getAttribute("data-result")), ["wrong_value", "unchecked", "found"], "one result per row");
  for (const pill of ["Wrong value", "Could not check", "Found"]) assert(list.textContent.includes(pill), pill);
  const copied: string[] = [];
  const previous = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: async (text: string) => { copied.push(text); } } });
  try {
    const buttons = list.getElementsByTagName("button");
    eq(buttons.map((b) => b.getAttribute("aria-label")), ["Copy SPF record name", "Copy DKIM record name", "Copy DMARC record name", "Copy published DMARC value"], "a wrong value has no Copy");
    buttons[3]?.click();
    await tick();
    eq(copied, ["v=DMARC1; p=reject"], "copies the found value verbatim");
    eq(status.textContent, "Copied.", "confirms the copy");
  } finally {
    if (previous) Object.defineProperty(navigator, "clipboard", previous);
    else Reflect.deleteProperty(navigator, "clipboard");
  }
});

test("r_tn_01_malformed_record_results_are_an_overall_result_only", () => {
  eq(readRecords({}), null, "no member");
  eq(readRecords({ dns_records: { spf: { status: "found", observed: [] } } }), null, "a record missing");
  eq(readRecords({ dns_records: { spf: { status: "maybe", observed: [] }, dkim: { status: "found", observed: [] }, dmarc: { status: "found", observed: [] } } }), null, "an unknown status");
  eq(readRecords({ dns_records: { spf: { status: "found", observed: [1] }, dkim: { status: "found", observed: [] }, dmarc: { status: "found", observed: [] } } }), null, "a non-text value");
});

test("r_tn_01_shared_instructions_name_each_record_without_inventing_values", () => {
  const text = instructionsText("calls.example.org", "relay");
  for (const expected of ["SPF (TXT record)", "DKIM (TXT record)", "DMARC (TXT record)", "relay._domainkey.calls.example.org", "_dmarc.calls.example.org", "platform team will send you the SPF and DKIM values"]) {
    assert(text.includes(expected), expected);
  }
  assert(!text.includes("Value:"), "no value line");
  assert(!instructionsText("calls.example.org", null).includes("DKIM (TXT record)"), "no DKIM row without a selector");
});
