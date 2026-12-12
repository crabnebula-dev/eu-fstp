// R-PG-01: open tokens with usual values. The programme editor shows a
// usual token as its option and any other token as "Other" with the
// value filled in, and reads both back unchanged. The open-calls page
// shows each cadence as plain words.

import { cadencePhrase, USUAL_CADENCES } from "../src/calls/cadence.js";
import { CALLS_LABELS } from "../src/calls/messages.en.js";
import { FIELDS } from "../src/creator/fields.js";
import { CATALOGUE } from "../src/creator/messages.en.js";
import { closedChoice, delayChoice, delayValue, MAX_DELAY_DAYS, OTHER, percentOk, usualChoice, usualValue } from "../src/creator/usual.js";
import { TEMPLATE_LICENCES } from "../src/onboarding/licences.js";
import { assert, eq, test } from "./support/harness.js";

const CADENCE = ["monthly", "quarterly", "twice_yearly", "yearly"];

/** R-PG-01: a usual token selects its own option. */
test("r_pg_01_usual_token_selects_its_option", () => {
  for (const token of CADENCE) {
    const c = usualChoice(CADENCE, token);
    eq(c.choice, token, `${token} selects its option`);
    eq(c.other, "", `${token} leaves Other empty`);
    eq(usualValue(CADENCE, c.choice, c.other), token, `${token} reads back unchanged`);
  }
});

/** R-PG-01: a token outside the usual values selects Other with the value filled in. */
test("r_pg_01_unknown_token_selects_other_with_the_value", () => {
  const c = usualChoice(CADENCE, "every_two_months");
  eq(c.choice, OTHER, "an unknown token selects Other");
  eq(c.other, "every_two_months", "Other holds the stored value");
  eq(usualValue(CADENCE, c.choice, c.other), "every_two_months", "it reads back unchanged");
  eq(usualValue(CADENCE, OTHER, "  biweekly  "), "biweekly", "Other text is trimmed");
});

/** R-PG-01: no value, an empty Other and a stray choice read as no value. */
test("r_pg_01_usual_value_empty_and_rejected_choices", () => {
  eq(usualChoice(CADENCE, null).choice, "", "null selects nothing");
  eq(usualChoice(CADENCE, "").choice, "", "an empty string selects nothing");
  eq(usualValue(CADENCE, "", ""), null, "no choice is no value");
  eq(usualValue(CADENCE, OTHER, "   "), null, "an empty Other is no value");
  eq(usualValue(CADENCE, "weekly", ""), null, "a choice outside the options is no value");
  assert(!/^[a-z]/.test(OTHER), "the Other value can never equal a token");
});

/** R-PG-01: every usual option of every field has a plain label. */
test("r_pg_01_usual_options_have_labels", () => {
  let seen = 0;
  const walk = (s: (typeof FIELDS)[number]["shape"]): void => {
    if (s.t === "usual") {
      for (const o of s.options) {
        seen++;
        const label = CATALOGUE.labels[`creator.option.${o}`];
        assert(label !== undefined && !label.includes("_"), `option ${o} has a plain label`);
      }
    } else if (s.t === "list") walk(s.item);
    else if (s.t === "object") for (const m of s.members) walk(m.shape);
  };
  for (const f of FIELDS) walk(f.shape);
  assert(seen >= 4, "the cadence options are found");
  const cadence = FIELDS.find((f) => f.key === "evaluation.p06_cadence");
  eq(cadence?.shape.t, "usual", "the call cadence is a select with Other");
});

/** R-PG-01: the open-calls page shows each cadence token as plain words. */
test("r_pg_01_cadence_renders_as_plain_words", () => {
  eq(USUAL_CADENCES.join(","), CADENCE.join(","), "the page knows the editor's cadences");
  for (const token of CADENCE) {
    const p = cadencePhrase(token);
    assert("id" in p, `${token} has catalogue words`);
    const words = "id" in p ? CALLS_LABELS[p.id] : undefined;
    assert(words !== undefined && !words.includes("_"), `${token} reads as words: ${words ?? ""}`);
  }
  const other = cadencePhrase("every_two_months");
  eq("text" in other ? other.text : "", "every two months", "another token loses its underscores");
});

const ROLES = ["programme_manager", "finance_approver", "auditor"];

/** R-PG-01: a closed list selects a stored token, and keeps an unknown one read-only as Other. */
test("r_pg_01_closed_list_selects_token_and_keeps_unknown_as_other", () => {
  eq(JSON.stringify(closedChoice(ROLES, "auditor")), JSON.stringify({ choice: "auditor", kept: null }), "a listed role selects its option");
  eq(JSON.stringify(closedChoice(ROLES, "head_of_unit")), JSON.stringify({ choice: "head_of_unit", kept: "head_of_unit" }), "an unknown role is kept");
  eq(JSON.stringify(closedChoice(ROLES, null)), JSON.stringify({ choice: "", kept: null }), "no value selects nothing");
});

/** R-PG-01: "Immediately" and "After n days" map to the stored delay tokens and back. */
test("r_pg_01_delay_maps_both_ways", () => {
  eq(delayValue("immediate", "now", "", ""), "immediate", "Immediately writes the token");
  eq(delayValue("immediate", "after", "7", ""), "after_7_days", "After 7 days writes after_7_days");
  eq(JSON.stringify(delayChoice("immediate", "immediate")), JSON.stringify({ kind: "now" }), "the token reads as Immediately");
  eq(JSON.stringify(delayChoice("immediate", "after_7_days")), JSON.stringify({ kind: "after", days: 7 }), "after_7_days reads as 7 days");
  for (const n of [1, 30, MAX_DELAY_DAYS]) {
    const v = delayValue("immediate", "after", String(n), "");
    const back = delayChoice("immediate", v);
    eq(back.kind === "after" ? back.days : -1, n, `${n} days round-trips`);
  }
});

/** R-PG-01: an unknown delay token is kept as Other; a bad number of days is refused. */
test("r_pg_01_delay_keeps_unknown_and_refuses_bad_days", () => {
  eq(JSON.stringify(delayChoice("immediate", "next_monday")), JSON.stringify({ kind: "other", token: "next_monday" }), "an unknown token is Other");
  eq(delayValue("immediate", "other", "", "next_monday"), "next_monday", "Other writes the kept token back");
  eq(JSON.stringify(delayChoice("immediate", "after_0_days")), JSON.stringify({ kind: "other", token: "after_0_days" }), "zero days is not a delay");
  for (const bad of ["", "0", "-3", "2.5", "seven", String(MAX_DELAY_DAYS + 1)]) {
    eq(delayValue("immediate", "after", bad, ""), "bad", `"${bad}" days is refused`);
  }
  eq(delayValue("immediate", "", "", ""), null, "no choice is no value");
});

/** R-PG-01: a preset is chosen only when nothing is stored. */
test("r_pg_01_usual_preset_applies_only_without_a_value", () => {
  const opts = ["financial_support_to_third_parties_grant"];
  eq(usualChoice(opts, null, opts[0] ?? null).choice, opts[0] ?? "", "no value takes the preset");
  eq(usualChoice(opts, "prize", opts[0] ?? null).choice, OTHER, "a stored other value stays Other");
  eq(usualChoice(opts, null, "not_an_option").choice, "", "a preset outside the options is ignored");
});

/** R-PG-01: the role, kind and fixed fields are no longer free text. */
test("r_pg_01_programme_fields_offer_choices", () => {
  const shapeAt = (key: string, member?: string): string => {
    const f = FIELDS.find((x) => x.key === key);
    if (f === undefined) return "missing";
    if (member === undefined) return f.shape.t;
    const s = f.shape.t === "list" ? f.shape.item : f.shape;
    return s.t === "object" ? (s.members.find((m) => m.name === member)?.shape.t ?? "missing") : "not an object";
  };
  eq(shapeAt("comms.p33_escalation", "to"), "enum", "the escalation recipient is a role select");
  eq(shapeAt("money.p66_reallocation", "approval"), "enum", "the reallocation approver is a role select");
  eq(shapeAt("comms.message_templates", "kind"), "enum", "the message kind is a select");
  eq(shapeAt("contract.p29_instrument", "instrument"), "enum", "the instrument is a select");
  eq(shapeAt("contract.p44_payment_nature"), "usual", "the payment nature is a select with Other");
  eq(shapeAt("comms.p35_group_removal_delay"), "delay", "the removal delay is a radio");
  eq(shapeAt("eligibility.p19_document_retention"), "fixed", "document retention is a fact");
  eq(shapeAt("comms.p37_inbound_messages"), "fixed", "inbound messages are a fact");
});

/** R-PG-01 (tenant P-69): a usual licence selects its option, any other selects Other with it filled in. */
test("r_pg_01_template_licence_maps_both_ways", () => {
  for (const l of TEMPLATE_LICENCES) {
    eq(usualValue(TEMPLATE_LICENCES, usualChoice(TEMPLATE_LICENCES, l).choice, ""), l, `${l} round-trips`);
  }
  const c = usualChoice(TEMPLATE_LICENCES, "CC-BY-NC-4.0");
  eq(c.choice, OTHER, "an unlisted licence selects Other");
  eq(usualValue(TEMPLATE_LICENCES, c.choice, c.other), "CC-BY-NC-4.0", "it reads back unchanged");
  eq(TEMPLATE_LICENCES[0], "CC-BY-4.0", "the P-69 default comes first");
});

/** R-PG-01 (P-02): the pass threshold takes the canonical percentage the cell parses. */
test("r_pg_01_threshold_takes_canonical_percentages", () => {
  for (const ok of ["0.00", "75.00", "99.99", "100.00"]) eq(percentOk(ok), true, `${ok} is a percentage`);
  for (const bad of ["75", "75.0", "75.000", "075.00", "100.01", "-1.00", "75,00", "75.00%", ""]) eq(percentOk(bad), false, `"${bad}" is refused`);
});

/** R-PG-01 (P-25, P-17): the language and the tie-break offer choices, with Other kept. */
test("r_pg_01_language_and_tie_break_offer_choices", () => {
  const lang = FIELDS.find((f) => f.key === "identity.p25_language")?.shape;
  assert(lang !== undefined && lang.t === "usual", "the language is a select with Other");
  const options = lang.t === "usual" ? lang.options : [];
  eq(options.length, 24, "the 24 official EU languages are offered");
  eq(usualChoice(options, "en").choice, "en", "English selects its option");
  eq(usualChoice(options, "uk").choice, OTHER, "another ISO 639 code selects Other");
  const tie = FIELDS.find((f) => f.key === "eligibility.p17_tie_break")?.shape;
  const kinds = tie?.t === "object" ? tie.members.map((m) => m.shape.t).join(",") : "";
  eq(kinds, "usual,usual", "both tie-break tokens offer their usual value and Other");
});
