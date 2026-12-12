// A refused action can disclose its decision reference (SA-09, R-CF-03).
import { call } from "../src/applicant/client.js";
import { frame, showFailure, t } from "../src/applicant/ui.js";
import { h } from "../src/core/dom.js";
import { explain } from "../src/onboarding/pages/signatories.js";
import { asFake, freshDom } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

test("r_cf_03_applicant_actions_keep_their_reference_and_reads_conceal_it", async () => {
  freshDom();
  const page = frame(t("app.not_found"));
  const original = globalThis.fetch;
  try {
    for (const [op, rule, eligible] of [
      ["proposal.withdraw", "R-SB-03", true],
      ["proposal.view", "R-AC-01", false],
      ["proposal.withdraw", "ADR-021", false],
      ["proposal.withdraw", "ACCOUNT-42", false],
    ] as const) {
      globalThis.fetch = async () => new Response(JSON.stringify({ code: "refused", rule }), {
        status: 403, headers: { "content-type": "application/json" },
      });
      const outcome = await call(op, { proposal: "7" }, op === "proposal.view" ? undefined : {}, () => null);
      assert(!outcome.ok && outcome.failure.kind === "refused", "the server refused the operation");
      showFailure(page, outcome.failure);
      const alert = asFake(page.alert);
      const button = alert.descendants().find((node) => node.getAttribute("aria-label") === "Decision reference");
      if (eligible) {
        assert(button !== undefined, "the action offers help");
        const region = alert.descendants().find((node) => node.getAttribute("id") === button.getAttribute("aria-controls"));
        assert(region !== undefined && region.hasAttribute("hidden"), "the reference starts hidden");
        button.click();
        assert(!region.hasAttribute("hidden"), "the reference is now visible");
        eq(region.textContent, "Reference: R-SB-03", "the actual refusal rule");
      } else {
        eq(button, undefined, "no disclosure");
        assert(!alert.textContent.includes(rule), "no identifier in the alert");
      }
    }
  } finally {
    globalThis.fetch = original;
  }
});

test("r_cf_03_sod07_onboarding_keeps_the_explanation_and_decision_reference", () => {
  freshDom();
  const alert = h("div", { role: "alert" });
  assert(explain(alert, { kind: "refused", code: "refused", rule: "SoD-07" }), "the special refusal is explained");
  assert(alert.textContent?.includes("Ask another tenant admin to grant it to you."), "plain next action");
  const button = asFake(alert).descendants().find((node) => node.getAttribute("aria-label") === "Decision reference");
  assert(button !== undefined, "the refusal has a reference");
  const region = asFake(alert).descendants().find((node) => node.getAttribute("id") === button.getAttribute("aria-controls"));
  assert(region !== undefined && region.hasAttribute("hidden"), "the reference starts hidden");
  button.click();
  assert(!region.hasAttribute("hidden"), "the opened reference is visible");
  eq(region.textContent, "Reference: SoD-07", "the signatory refusal rule");
});
