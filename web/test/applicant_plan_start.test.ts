// The plan form starts from the plan the cell holds (`applicant/planform.ts`
// `startRows`; R-EV-05, ADR-006). A recorded plan never shows as an empty
// form, and a Stage 2 revision starts from the current plan. Every value
// here is synthetic.

import { MAX_MILESTONES, MAX_TASKS, startRows } from "../src/applicant/planform.js";
import { type PlanMilestone, dayOf } from "../src/applicant/wire.js";
import { eq, test } from "./support/harness.js";

/** A milestone of `amount` from `start` to `due`. */
function ms(amount: string, start: string, due: string): PlanMilestone {
  const s = dayOf(start);
  const d = dayOf(due);
  if (s === null || d === null) throw new Error("a synthetic day did not parse");
  return { amount, start: s, due: d };
}

/** R-EV-05: each held task and milestone becomes a row with its amount and days as the inputs show them. */
test("r_ev_05_plan_form_starts_from_the_held_plan", () => {
  const rows = startRows([
    [ms("1000.00", "2027-03-01", "2027-04-30"), ms("500.00", "2027-05-01", "2027-06-30")],
    [ms("250.50", "2027-07-01", "2027-07-01")],
  ]);
  eq(rows, [
    [{ amount: "1000.00", start: "2027-03-01", due: "2027-04-30" }, { amount: "500.00", start: "2027-05-01", due: "2027-06-30" }],
    [{ amount: "250.50", start: "2027-07-01", due: "2027-07-01" }],
  ], "two tasks, in plan order");
});

/** R-EV-05: no plan, or a plan of no task, starts with no rows, so the form makes its one empty task. */
test("r_ev_05_plan_form_without_a_plan_starts_empty", () => {
  eq(startRows(null), [], "no plan yet");
  eq(startRows([]), [], "a plan of no task");
  eq(startRows([[]]), [], "a task with no milestone is left out");
});

/** R-EV-05: a held plan larger than one form keeps the form's bounds. */
test("r_ev_05_plan_form_start_keeps_the_form_bounds", () => {
  const task = Array.from({ length: MAX_MILESTONES + 3 }, () => ms("1.00", "2027-01-01", "2027-01-02"));
  const rows = startRows(Array.from({ length: MAX_TASKS + 2 }, () => task));
  eq([rows.length, rows[0]?.length], [MAX_TASKS, MAX_MILESTONES], "at most the form's tasks and milestones");
});
