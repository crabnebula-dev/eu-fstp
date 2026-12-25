// The call board summary counts (issue #100, R-EV-01, NOTE 3, NOTE 6).
// The board counts a selection from each row's recorded stage 1 pass,
// which the server reports, so a proposal keeps counting as selected
// after it is withdrawn or falls below the cut-off. NOT_SELECTED splits
// into the stage 1 close and the cut-off. Every value is synthetic.

import type { ApiClient, ApiOutcome, OperationRef } from "../src/core/api.js";
import { COORDINATOR_PAGES } from "../src/coordinator/pages.js";
import { boardCounts, isBoard, isIntakeQueue, type BoardRow } from "../src/coordinator/models.js";
import type { StateTag } from "../src/reviewer/kit.js";
import type { PageEnv } from "../src/reviewer/kit.js";
import { assert, eq, test } from "./support/harness.js";
import { FakeElement, fakeDocument, freshDom } from "./support/fakedom.js";

const g = globalThis as unknown as Record<string, unknown>;

let next = 100;
function row(state: StateTag, stage1_passed: boolean): BoardRow {
  next += 1;
  return { proposal: String(next), state, title: "Synthetic title", stage1_passed };
}

/** R-EV-01, NOTE 3: a withdrawal before the stage 1 close counts as neither selected nor not selected. */
test("r_ev_01_note_3_withdrawn_before_stage1_close_is_not_selected", () => {
  const c = boardCounts([row("WITHDRAWN", false)]);
  eq(c.selected, 0, "no recorded pass");
  eq(c.notSelectedStage1 + c.notSelectedCutOff, 0, "WITHDRAWN is not NOT_SELECTED");
});

/** R-EV-01, NOTE 3: a withdrawal after a stage 1 pass keeps counting as selected. */
test("r_ev_01_note_3_withdrawn_after_stage1_pass_stays_selected", () => {
  const c = boardCounts([row("WITHDRAWN", true)]);
  eq(c.selected, 1, "the recorded pass counts");
  assert(c.movedOn, "the page explains that a selection keeps counting");
});

/** R-EV-01, NOTE 3: NOT_SELECTED at the stage 1 close counts in the stage 1 split only. */
test("r_ev_01_note_3_not_selected_at_stage1_counts_in_stage1", () => {
  const c = boardCounts([row("NOT_SELECTED", false)]);
  eq(c.selected, 0, "no recorded pass");
  eq(c.notSelectedStage1, 1, "stage 1");
  eq(c.notSelectedCutOff, 0, "cut-off");
});

/** R-EV-01, NOTE 3, NOTE 6: NOT_SELECTED below the cut-off counts as selected and in the cut-off split. */
test("r_ev_01_note_3_not_selected_below_cut_off_stays_selected", () => {
  const c = boardCounts([row("NOT_SELECTED", true)]);
  eq(c.selected, 1, "the recorded pass counts");
  eq(c.notSelectedStage1, 0, "stage 1");
  eq(c.notSelectedCutOff, 1, "cut-off");
});

/** R-EV-01, NOTE 3: the selected count equals the recorded passes, and the two splits add up to every NOT_SELECTED. */
test("r_ev_01_note_3_counts_match_the_recorded_outcomes", () => {
  const rows = [
    row("STAGE1", false),
    row("STAGE2", true),
    row("RANKED", true),
    row("IRC_REVIEW", true),
    row("WITHDRAWN", false),
    row("WITHDRAWN", true),
    row("NOT_SELECTED", false),
    row("NOT_SELECTED", false),
    row("NOT_SELECTED", true),
  ];
  const c = boardCounts(rows);
  eq(c.selected, rows.filter((r) => r.stage1_passed).length, "selected = recorded passes");
  eq(c.selected, 5, "selected");
  eq(
    c.notSelectedStage1 + c.notSelectedCutOff,
    rows.filter((r) => r.state === "NOT_SELECTED").length,
    "the splits add up to NOT_SELECTED",
  );
  eq(c.notSelectedStage1, 2, "stage 1");
  eq(c.notSelectedCutOff, 1, "cut-off");
  eq(c.waiting, 1, "waiting");
  eq(boardCounts([]).selected, 0, "an empty board");
  assert(!boardCounts([row("STAGE2", true)]).movedOn, "STAGE2 alone has not moved on");
});

/** R-EV-01, NOTE 3: the board guard needs the recorded outcome on every row. */
test("r_ev_01_note_3_board_guard_needs_the_stage1_outcome", () => {
  assert(isBoard([row("STAGE1", false)]), "a full row");
  assert(!isBoard([{ proposal: "11", state: "STAGE1", title: "Synthetic title" }]), "a row without the outcome");
  assert(!isBoard([{ proposal: "11", state: "STAGE1", title: "Synthetic title", stage1_passed: "yes" }]), "a text outcome");
});

/** R-EV-01: the intake queue keeps its row shape, with no stage 1 outcome. */
test("r_ev_01_note_3_intake_rows_keep_their_shape", () => {
  const queue = (row: Record<string, unknown>): unknown => ({ knock_out: [], proposals: [row] });
  assert(isIntakeQueue(queue({ proposal: "11", state: "SUBMITTED", title: "Synthetic title" })), "the intake row");
  assert(
    !isIntakeQueue(queue({ proposal: "11", state: "SUBMITTED", title: "Synthetic title", stage1_passed: false })),
    "the intake row is closed",
  );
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
        return { kind: "refused", code: "refused", rule: "actor" };
      }
      return validate(r) ? { kind: "done", body: r } : { kind: "failed", reason: "invalid_response" };
    },
  };
  return { api, root: fakeDocument.body as unknown as HTMLElement, navigate: () => undefined };
}

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 20));

/** R-EV-01, NOTE 3: the board page heads its table with the selected count and both not-selected counts. */
test("r_ev_01_note_3_board_page_states_the_split_counts", async () => {
  freshDom();
  g["HTMLButtonElement"] = FakeElement;
  g["location"] = { protocol: "http:", hostname: "a.fstp.localhost", port: "8990", pathname: "/app/calls/5/board" };
  const board = [
    { proposal: "11", state: "WITHDRAWN", title: "Synthetic one", stage1_passed: true },
    { proposal: "12", state: "NOT_SELECTED", title: "Synthetic two", stage1_passed: true },
    { proposal: "13", state: "NOT_SELECTED", title: "Synthetic three", stage1_passed: false },
    { proposal: "14", state: "RANKED", title: "Synthetic four", stage1_passed: true },
  ];
  const p = COORDINATOR_PAGES.find((x) => x.route.name === "coordinator.board");
  assert(p !== undefined, "the board page");
  await p.mount(env({ "GET /calls/5/board": board }), { call: "5" });
  await tick();
  const summary = fakeDocument.getElementById("board-summary") as FakeElement | null;
  assert(summary !== null, `no summary in: ${(fakeDocument.body.textContent ?? "").slice(0, 400)}`);
  eq(
    summary.textContent,
    "Proposals selected for Stage 2: 3. Not selected at Stage 1: 1. Not selected below the cut-off: 1.",
    "the summary",
  );
});
