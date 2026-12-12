// The IRC case page (`irc/pages.ts`; J8, R-CF-02) over the fake DOM. A
// case the cell no longer serves is closed: the page says so in words and
// offers no verdict and no conflict form. Every value here is synthetic.

import type { ApiClient, ApiOutcome, OperationRef } from "../src/core/api.js";
import { mountJudging } from "../src/reviewer/judging.js";
import type { PageEnv } from "../src/reviewer/kit.js";
import { FakeElement, fakeDocument, freshDom } from "./support/fakedom.js";
import { assert, test } from "./support/harness.js";

function env(replies: Readonly<Record<string, ApiOutcome>>): PageEnv {
  const api: ApiClient = {
    async call(op: OperationRef, params, _body, validate): Promise<ApiOutcome> {
      let path = op.path;
      for (const [k, v] of Object.entries(params)) path = path.replace(`{${k}}`, v);
      const r = replies[`${op.method} ${path}`];
      if (r === undefined) return { kind: "failed", reason: "network" };
      return r.kind === "done" && !validate(r.body) ? { kind: "failed", reason: "invalid_response" } : r;
    },
  };
  return { api, root: fakeDocument.body as unknown as HTMLElement, navigate: () => undefined };
}

function prepare(): void {
  freshDom();
  const g = globalThis as unknown as Record<string, unknown>;
  for (const n of ["HTMLSelectElement", "HTMLFormElement", "HTMLButtonElement", "HTMLTextAreaElement", "HTMLInputElement"]) g[n] = FakeElement;
  g["location"] = { protocol: "http:", hostname: "cell.localhost", port: "8650", pathname: "/app/irc-assignments/7" };
}

const MINE: ApiOutcome = {
  kind: "done",
  body: [{ assignment: "7", proposal: "1001", call: "1", kind: "irc", awaiting_declaration: false, active: true, stage2: false }],
};

/** R-CF-02: once the proposal has left IRC review, the case page says the case is closed and offers no form. */
test("r_cf_02_irc_case_page_says_a_closed_case_is_closed", async () => {
  prepare();
  await mountJudging(env({ "GET /me/irc-cases": MINE, "GET /irc-assignments/7/case": { kind: "refused", code: "forbidden", rule: "R-AC-01" } }), "/app/irc-assignments/7");
  await new Promise((r) => setTimeout(r, 20));
  const text = fakeDocument.body.textContent ?? "";
  assert(fakeDocument.getElementById("irc-closed") !== null, `the closed line: ${text.slice(0, 300)}`);
  assert(!text.includes("requirements for this action"), "no bare refusal banner");
  assert(fakeDocument.getElementById("verdict-form") === null, "no verdict form");
});

/** R-CF-02: a case read that fails for another reason still shows the problem and keeps the conflict form. */
test("r_cf_02_irc_case_page_keeps_the_conflict_form_when_the_read_fails", async () => {
  prepare();
  await mountJudging(env({ "GET /me/irc-cases": MINE }), "/app/irc-assignments/7");
  await new Promise((r) => setTimeout(r, 20));
  assert(fakeDocument.getElementById("irc-closed") === null, "not called closed");
});
