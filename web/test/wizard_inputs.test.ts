// The set-up wizard's inputs and sub-steps: the kit money and date
// inputs (ADR-006, R-NF-03), the creator editor's list rows and facts
// (R-PG-01), and the sub-steps of the long wizard stages. Every value
// here is synthetic.

import { groupedAmount, ungroupedAmount } from "../src/core/money.js";
import { fieldEditor, tokenWords } from "../src/creator/editor.js";
import { fieldOf, fieldsOf } from "../src/creator/fields.js";
import type { ReportResult } from "../src/creator/model.js";
import { STAGES, afterSubStep, subStepIndex, subStepOfResult, subStepPath, subStepsOf, type StageId, type SubStep } from "../src/setup/model.js";
import { reviewRows, shortValue, teamTables, wordCut } from "../src/setup/view.js";
import { stageStates } from "../src/setup/model.js";
import { dateInput, dayRead, moneyInput, moneyRead } from "../src/ui/form.js";
import { FakeElement, asFake, freshDom, sinkUses } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

/** Runs `fn` with the control classes the fake DOM leaves out, as the kit checks them. */
function withControlClasses(fn: () => void): void {
  const g = globalThis as unknown as Record<string, unknown>;
  const names = ["HTMLTextAreaElement", "HTMLSelectElement", "HTMLButtonElement"];
  const added = names.filter((n) => g[n] === undefined);
  for (const n of added) g[n] = n === "HTMLButtonElement" ? FakeElement : class {};
  try {
    fn();
  } finally {
    for (const n of added) delete g[n];
  }
}

function stage(id: StageId): (typeof STAGES)[number] {
  const s = STAGES.find((x) => x.id === id);
  assert(s !== undefined, `stage ${id}`);
  return s;
}

function result(field: string | null, severity: "failure" | "warning", step: string | null = null): ReportResult {
  return { check: "FieldUnset", severity, acknowledged: false, key: `k:${field ?? step ?? ""}`, field, step, values: [], rule: null };
}

// ---------------------------------------------------------------------------
// Money
// ---------------------------------------------------------------------------

/** ADR-006: a money field shows whole euros grouped by three and sends the canonical amount. */
test("adr006_money_field_shows_grouped_digits_and_reads_the_wire_amount", () => {
  eq(groupedAmount("2000000.00"), "2,000,000.00", "millions");
  eq(groupedAmount("400.50"), "400.50", "under a thousand");
  eq(groupedAmount("1000.00"), "1,000.00", "one group");
  eq(moneyRead("2,000,000.00"), { kind: "value", value: "2000000.00" }, "grouped text reads as the wire amount");
  eq(moneyRead("2000000.00"), { kind: "value", value: "2000000.00" }, "ungrouped text reads the same");
  eq(moneyRead("  1,234.50 "), { kind: "value", value: "1234.50" }, "spaces around it are dropped");
});

/** ADR-006: only commas that group by three are display; every other spelling is still refused, never normalised. */
test("adr006_money_field_refuses_misgrouped_and_non_canonical_text", () => {
  for (const bad of ["1,23,456.00", "2000,000.00", "1,234.5", "1234.5", "01,234.50", "€1,234.50", "1.234,50", ",123.00"]) {
    eq(moneyRead(bad), { kind: "bad" }, bad);
  }
  eq(ungroupedAmount("1,23,456.00"), "1,23,456.00", "a misgrouped text keeps its commas, so the grammar refuses it");
  eq(groupedAmount("1234.5"), "1234.5", "a refused text is shown as typed");
});

/** ADR-006: an empty money field is empty, not zero and not an error. */
test("adr006_money_field_reads_empty_text_as_no_value", () => {
  eq(moneyRead(""), { kind: "empty" }, "empty");
  eq(moneyRead("   "), { kind: "empty" }, "spaces only");
});

/** ADR-006, R-NF-03: the kit money input puts "€" before the control, names it in the description and groups again on leaving. */
test("adr006_money_input_builds_the_currency_and_regroups_on_blur", () => {
  freshDom();
  const m = moneyInput({ id: "budget", "aria-describedby": "budget-hint" }, "2000000.00");
  const root = asFake(m.root);
  const control = asFake(m.control);
  eq(control.value, "2,000,000.00", "the stored amount is shown grouped");
  eq(control.getAttribute("inputmode"), "decimal", "a decimal keypad");
  eq(control.getAttribute("aria-describedby"), "budget-hint budget.currency", "the hint and the currency");
  eq(root.children[0]?.textContent, "€", "the currency comes first");
  control.value = "1234567.89";
  control.dispatchEvent(new Event("blur"));
  eq(control.value, "1,234,567.89", "regrouped when the person leaves the field");
  control.value = "12,34.00";
  control.dispatchEvent(new Event("blur"));
  eq(control.value, "12,34.00", "text it cannot read is left as typed");
  eq(m.read(), { kind: "bad" }, "and reads as bad");
  eq(sinkUses, [], "no HTML sink reached");
});

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

/** R-NF-03: a date input holds a real calendar day as `YYYY-MM-DD`. */
test("r_nf_03_date_field_reads_a_real_calendar_day", () => {
  eq(dayRead("2026-01-01"), { kind: "value", value: "2026-01-01" }, "a day");
  eq(dayRead("2028-02-29"), { kind: "value", value: "2028-02-29" }, "a leap day");
  eq(dayRead(""), { kind: "empty" }, "empty");
});

/** R-NF-03: a day that does not exist, or another spelling, is refused. */
test("r_nf_03_date_field_refuses_days_that_do_not_exist", () => {
  for (const bad of ["2026-02-30", "2027-02-29", "2026-13-01", "01/02/2026", "2026-1-01", "20260101"]) {
    eq(dayRead(bad), { kind: "bad" }, bad);
  }
});

/** R-NF-03: the kit date input is the browser's date control, with no format hint, and drops a stored text that is not a day. */
test("r_nf_03_date_input_is_a_date_control_without_a_format_hint", () => {
  freshDom();
  const d = dateInput({ id: "start" }, "2026-01-01");
  const control = asFake(d.control);
  eq(control.getAttribute("type"), "date", "a date control");
  eq(control.value, "2026-01-01", "the stored day");
  eq(control.getAttribute("aria-describedby"), null, "no format hint");
  eq(d.read(), { kind: "value", value: "2026-01-01" }, "reads the day");
  const empty = dateInput({ id: "end" }, "31/12/2028");
  eq(asFake(empty.control).value, "", "a stored text that is not a day is not put in the date control");
  eq(empty.read(), { kind: "empty" }, "so it reads as empty");
});

// ---------------------------------------------------------------------------
// The creator editor
// ---------------------------------------------------------------------------

/** R-PG-01, ADR-006: the editor's amount and date fields send the wire values, and say why not in words. */
test("r_pg_01_editor_money_and_date_fields_send_wire_values", () => {
  freshDom();
  withControlClasses(() => {
    const budget = fieldOf("funder.p56_fstp_budget");
    assert(budget !== null, "the budget field");
    const b = fieldEditor(budget, "2000000.00", { mark: true, prefix: "budget" });
    const input = asFake(b.root).descendants().find((e) => e.getAttribute("data-path") === "");
    assert(input !== undefined, "the amount control");
    eq(input.value, "2,000,000.00", "shown grouped");
    eq(b.read(), { ok: true, value: "2000000.00" }, "read back in the wire form");
    input.value = "2,000,000";
    const r = b.read();
    assert(!r.ok, "an amount without cents is refused");
    eq(r.problems[0]?.message, "Enter an amount in euro with two decimals, such as 1,234.50.", "in words");
    assert(!asFake(b.root).textContent.includes("YYYY") && !asFake(b.root).textContent.includes("1234.50."), "no raw format hint");

    const dates = fieldOf("funder.p57_action_dates");
    assert(dates !== null, "the action dates field");
    const v = { start: "2026-01-01", end: "2028-12-31", periods: [{ end: "2027-06-30", deadline: "2027-08-31" }] };
    const d = fieldEditor(dates, v, { mark: true, prefix: "dates" });
    const controls = asFake(d.root).descendants().filter((e) => e.getAttribute("type") === "date");
    eq(controls.length, 4, "every day is a date control");
    eq(d.read(), { ok: true, value: v }, "the days read back as stored");
    assert(!asFake(d.root).textContent.includes("YYYY-MM-DD"), "no format hint");
  });
});

/**
 * R-PG-01, R-NF-03: a list is one row per item with a remove icon button
 * named for its item, and one "Add" under the rows. The item number is
 * read by assistive technology only.
 */
test("r_pg_01_editor_list_is_compact_rows_with_named_remove_buttons", () => {
  freshDom();
  withControlClasses(() => {
    const ko = fieldOf("evaluation.p09_knock_outs");
    assert(ko !== null, "the knock-out field");
    const e = fieldEditor(ko, [{ id: "1", text: "Synthetic one" }, { id: "2", text: "Synthetic two" }], { mark: true, prefix: "ko" });
    const root = asFake(e.root);
    const rows = root.descendants().filter((x) => x.getAttribute("data-item") !== null);
    eq(rows.length, 2, "one row per item");
    const removes = root.descendants().filter((x) => x.getAttribute("data-action") === "remove");
    eq(removes.map((x) => x.getAttribute("aria-label")), ["Remove item 1 of Knock-out criteria", "Remove item 2 of Knock-out criteria"], "each remove button names its item");
    eq(removes.map((x) => x.textContent), ["", ""], "a glyph only, drawn by the style sheet");
    const adds = root.descendants().filter((x) => x.getAttribute("data-action") === "add");
    eq(adds.length, 1, "one Add");
    eq(adds[0]?.textContent, "Add an item to Knock-out criteria", "named in full for assistive technology");
    const labels = root.descendants().filter((x) => x.localName === "label" && x.textContent.includes("item 1"));
    eq(labels.length, 1, "the first item's label");
    eq(labels[0]?.getAttribute("class"), "fstp-visually-hidden", "is hidden on screen: the row shows no item heading");
    removes[0]?.click();
    eq(e.read(), { ok: true, value: [{ id: "2", text: "Synthetic two" }] }, "remove keeps the other item and its id");
  });
});

/** R-PG-01: with facts, the AI model shows in words and is kept as it is; without, it stays an editor. */
test("r_pg_01_editor_shows_values_no_list_offers_as_facts_in_words", () => {
  freshDom();
  withControlClasses(() => {
    const ai = fieldOf("evaluation.p21_inference");
    assert(ai !== null, "the AI model field");
    const v = { provider: "placeholder", primary: "placeholder-model", fallbacks: [] };
    const fact = fieldEditor(ai, v, { mark: true, prefix: "ai", facts: true });
    const root = asFake(fact.root);
    eq(root.getAttribute("data-fact"), "", "a fact");
    assert(root.textContent.includes("A stand-in model, not chosen yet"), "the model in words");
    assert(!root.textContent.includes("placeholder"), "no raw token");
    eq(root.descendants().filter((x) => x.localName === "input").length, 0, "no text box");
    eq(fact.read(), { ok: true, value: v }, "the value is kept");
    eq(fact.touched(), false, "never sent as a change");
    const editor = asFake(fieldEditor(ai, v, { mark: true, prefix: "ai2" }).root);
    eq(editor.getAttribute("data-fact"), null, "without facts it is an editor");
    const empty = asFake(fieldEditor(ai, null, { mark: true, prefix: "ai3", facts: true }).root);
    eq(empty.getAttribute("data-fact"), null, "an empty value is entered in its editor");
    eq(tokenWords("annexe-6-mou"), "Annex 6 memorandum of understanding", "the template in words");
    eq(tokenWords("tenant-template"), "Tenant template", "a token the catalogue has no words for reads as a phrase");
  });
});

// ---------------------------------------------------------------------------
// Sub-steps
// ---------------------------------------------------------------------------

/** R-PG-01: the long stages split into sub-steps that show each field of their steps exactly once. */
test("r_pg_01_setup_sub_steps_show_every_field_of_the_stage_once", () => {
  const ev = subStepsOf(stage("evaluation"));
  eq(ev.map((x) => x.id), ["scoring", "reviewers", "assessment", "money", "contract", "support"], "the evaluation sub-steps");
  for (const id of ["programme", "evaluation"] as const) {
    const s = stage(id);
    const placed = subStepsOf(s).flatMap((x) => x.fields);
    const all = s.steps.flatMap((st) => fieldsOf(st).map((f) => f.key));
    eq([...placed].sort(), [...all].sort(), `${id}: every field, each once`);
  }
  eq(subStepsOf(stage("programme")).map((x) => x.id), ["funder", "identity"], "the programme sub-steps");
  const one = subStepsOf(stage("applicants"));
  eq(one.length, 1, "a short stage is one screen");
  eq(one[0]?.fields.length, fieldsOf("eligibility").length + fieldsOf("funding").length, "with every field");
});

/** R-PG-01: the page address names a sub-step by its `part`; the first one is the stage's own path. */
test("r_pg_01_setup_sub_step_address_round_trips", () => {
  const ev = subStepsOf(stage("evaluation"));
  eq(subStepIndex(ev, "money"), 3, "a known part");
  eq(subStepIndex(ev, null), 0, "no part is the first");
  eq(subStepIndex(ev, "nonsense"), 0, "an unknown part is the first");
  eq(subStepPath("7", "evaluation", ev, 0), "/app/programmes/7/setup/evaluation", "the first sub-step");
  eq(subStepPath("7", "evaluation", ev, 3), "/app/programmes/7/setup/evaluation?part=money", "a later one");
  eq(subStepPath("7", "evaluation", ev, 99), "/app/programmes/7/setup/evaluation", "out of range goes to the stage");
  for (const [i, x] of ev.entries()) eq(subStepIndex(ev, new URLSearchParams(subStepPath("7", "evaluation", ev, i).split("?")[1] ?? "").get("part")), i, `${x.id} round trips`);
});

/** R-PG-01: a report result belongs to the sub-step that shows its field, else to the last one of its step. */
test("r_pg_01_setup_sub_step_of_a_report_result", () => {
  const ev = subStepsOf(stage("evaluation"));
  eq(subStepOfResult(ev, result("money.p05_recipient_cap", "failure")), 3, "by its field");
  eq(subStepOfResult(ev, result("evaluation.p16_voting", "failure")), 1, "by its field in the committee part");
  eq(subStepOfResult(ev, result(null, "failure", "evaluation")), 2, "a step result goes to the last part with that step");
  eq(subStepOfResult(ev, result(null, "failure", "identity")), null, "a step of another stage");
  const one: SubStep[] = subStepsOf(stage("applicants"));
  eq(subStepOfResult(one, result("eligibility.minors", "failure")), null, "a one-screen stage has no sub-step");
});

/** R-PG-01: "Save and continue" opens the next sub-step, stays on a failure of its own, and leaves the stage only when it validates. */
test("r_pg_01_setup_save_and_continue_moves_through_the_sub_steps", () => {
  const ev = subStepsOf(stage("evaluation"));
  eq(afterSubStep(ev, 0, [], false), { kind: "sub", sub: 1 }, "next sub-step");
  eq(afterSubStep(ev, 0, [result("evaluation.p01_criteria", "failure")], false), { kind: "stay" }, "a failure of this part keeps it");
  eq(afterSubStep(ev, 0, [result("evaluation.p01_criteria", "warning")], false), { kind: "sub", sub: 1 }, "a warning waits for the review");
  eq(afterSubStep(ev, 0, [result("money.p05_recipient_cap", "failure")], false), { kind: "sub", sub: 1 }, "a failure of a later part does not block");
  eq(afterSubStep(ev, 5, [], true), { kind: "stage" }, "the last part leaves a valid stage");
  eq(afterSubStep(ev, 5, [result("evaluation.p01_criteria", "failure")], false), { kind: "stay" }, "the last part stays while the stage fails");
  const one = subStepsOf(stage("applicants"));
  eq(afterSubStep(one, 0, [], true), { kind: "stage" }, "a one-screen stage is its own last part");
});

// ---------------------------------------------------------------------------
// Summary words, the review list and the team
// ---------------------------------------------------------------------------

/** R-NF-04: long text is cut at a word, never inside one. */
test("r_nf_04_setup_summary_cuts_long_text_at_a_word", () => {
  eq(wordCut("Short text", 48), "Short text", "short text stays");
  eq(wordCut("Synthetic text. The persons and categories SuperSAFE supports are not in the spec.", 48), "Synthetic text. The persons and categories…", "cut at a word");
  eq(wordCut("Averyveryverylongwordwithoutanyspaces", 10), "Averyvery…", "one long word is cut where it must be");
  eq(wordCut("  spaced\n out  ", 48), "spaced out", "white space is one space");
  eq(shortValue("2000000.00", "funder.p56_fstp_budget"), "€2,000,000", "an amount in euros");
  eq(shortValue({ scale_max: 5, criteria: [{}, {}, {}] }, "evaluation.p01_criteria"), "3 criteria", "criteria by their count");
});

/** R-NF-03: the review page lists each stage once, with its values in words and a named Change link. */
test("r_nf_03_setup_review_rows_list_each_stage_with_a_change_link", () => {
  freshDom();
  const states = stageStates({ revision: "r1", results: [] }, true, false);
  const list = asFake(reviewRows(states, { programme: "7", draft: null, team: [] }));
  const rows = list.descendants().filter((e) => e.getAttribute("data-review-card") !== null);
  eq(rows.map((e) => e.getAttribute("data-review-card")), ["programme", "applicants", "evaluation", "team", "communications"], "one row per stage of the draft");
  const links = list.descendants().filter((e) => e.localName === "a");
  eq(links.map((e) => e.getAttribute("aria-label")), ["Change Programme", "Change Applicants", "Change Evaluation and money", "Change Team", "Change Communications"], "named Change links");
  eq(sinkUses, [], "no HTML sink reached");
});

/** R-NF-03: an empty team shows one empty state, not a table per role group. */
test("r_nf_03_setup_empty_team_shows_one_empty_state", () => {
  freshDom();
  const empty = asFake(teamTables([]));
  eq(empty.descendants().filter((e) => e.getAttribute("data-empty-state") !== null).length, 1, "one empty state");
  eq(empty.descendants().filter((e) => e.localName === "table").length, 0, "no table");
});
