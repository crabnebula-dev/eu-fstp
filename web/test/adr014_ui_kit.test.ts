// The one page table of the shell (`core/pages.ts`), the component kit
// (`ui/kit.ts`), the parts that load on their own (`ui/section.ts`) and
// the onboarding stepper and progress built on them (ADR-014, R-NF-03,
// R-TN-01, SA-09). Every value here is synthetic.

import { createPageSignals, createPageTable, type PageEntry } from "../src/core/pages.js";
import { RouterError } from "../src/core/router.js";
import { ONBOARDING_STEPS, nextOpenStep, progressOf, type AdminRow, type StepStatus } from "../src/onboarding/model.js";
import { secondAdminHint, stepNav } from "../src/onboarding/pages/common.js";
import { appPages } from "../src/shell/routes.js";
import { badge, linkButton, progressBar, stepper, type StepperItem } from "../src/ui/kit.js";
import { loadSection } from "../src/ui/section.js";
import { type FakeElement, asFake, freshDom } from "./support/fakedom.js";
import { assert, eq, test, thrown } from "./support/harness.js";

const id = (s: string): boolean => /^[0-9]{1,39}$/.test(s);

function page(name: string, pattern: string, segments: PageEntry["segments"] = {}): PageEntry {
  return { name, pattern, segments, show: () => undefined };
}

/** The descendants of `el` with attribute `name` (and `value`, when given). */
function withAttr(el: FakeElement, name: string, value?: string): FakeElement[] {
  return el.descendants().filter((e) => {
    const v = e.getAttribute(name);
    return v !== null && (value === undefined || v === value);
  });
}

// ---------------------------------------------------------------------------
// The page table
// ---------------------------------------------------------------------------

/** ADR-014, SA-09: the table routes a path to its one page, with its checked parameters. */
test("adr014_page_table_routes_a_path_to_its_one_page", () => {
  const table = createPageTable([page("a.list", "/app/a"), page("a.one", "/app/a/{item}", { item: id })]);
  eq(table.match("/app/a")?.page.name, "a.list", "a literal path");
  const m = table.match("/app/a/42");
  eq(m?.page.name, "a.one", "a parameter path");
  eq(m?.params, { item: "42" }, "the parameter");
  eq(table.routes.map((r) => r.pattern), ["/app/a", "/app/a/{item}"], "the routes in table order");
});

/** ADR-014, SA-09: a path no page holds, or a parameter its check refuses, matches nothing. */
test("adr014_page_table_matches_nothing_for_an_unknown_path_or_a_refused_parameter", () => {
  const table = createPageTable([page("a.one", "/app/a/{item}", { item: id })]);
  eq(table.match("/app/b"), null, "an unknown path");
  eq(table.match("/app/a/not-an-id"), null, "a refused parameter");
  eq(table.match("/app/a/%2e%2e"), null, "a dot segment in disguise");
  eq(table.match(""), null, "an empty path");
});

/**
 * ADR-014, SA-09: two features that claim the same path are refused when
 * the table is built, wherever each was declared. Before this table each
 * feature had its own router, and the first one asked won.
 */
test("adr014_page_table_refuses_two_features_that_claim_one_path", () => {
  const e = thrown(
    () => createPageTable([page("admin.page", "/app/admin/x"), page("other.page", "/app/admin/{thing}", { thing: () => true })]),
    "two pages on one path",
  );
  assert(e instanceof RouterError, "a RouterError");
  assert(thrown(() => createPageTable([page("same", "/app/a"), page("same", "/app/b")]), "a repeated name") instanceof RouterError, "a repeated name");
});

/** ADR-014, SA-09: every page of the shell sits in one table that builds, and each onboarding step routes to the onboarding page. */
test("adr014_sa09_every_shell_page_builds_into_one_table", () => {
  const table = createPageTable(appPages());
  eq(new Set(table.routes.map((r) => r.name)).size, table.routes.length, "each page name once");
  for (const s of ONBOARDING_STEPS) {
    eq(table.match(`/app/admin/onboarding/${s}`)?.page.name, "onboarding.step", `step ${s}`);
  }
  eq(table.match("/app/admin/onboarding/summary")?.page.name, "onboarding.summary", "the summary, not a step");
  eq(table.match("/app/admin/onboarding/nope"), null, "an unknown step");
});

/** ADR-014: a page's signal aborts as soon as the next page begins, and the new one is live. */
test("adr014_page_signal_aborts_when_the_next_page_begins", () => {
  const signals = createPageSignals();
  const first = signals.begin();
  assert(!first.aborted, "the first page is live");
  const second = signals.begin();
  assert(first.aborted, "the first page is left");
  assert(!second.aborted, "the second page is live");
  signals.begin();
  assert(second.aborted, "the second page is left");
});

// ---------------------------------------------------------------------------
// The kit
// ---------------------------------------------------------------------------

const ITEMS: readonly StepperItem[] = [
  { key: "one", name: "One", status: "done", state: "done", href: "/app/x/one", current: false },
  { key: "two", name: "Two", status: "open", state: "todo", href: "/app/x/two", current: true, attrs: { "data-status": "open" } },
  { key: "three", name: "Three", status: "locked", state: "locked", href: null, current: false },
];

/** R-NF-03: each step names its status in words, the current one is marked, and a locked step holds no link. */
test("r_nf_03_stepper_names_each_status_and_links_only_open_steps", () => {
  freshDom();
  const nav = asFake(stepper(ITEMS, { id: "steps", label: "Steps" }));
  eq(nav.localName, "nav", "a nav landmark");
  eq(nav.getAttribute("aria-label"), "Steps", "its name");
  const lis = withAttr(nav, "data-step");
  eq(lis.map((l) => l.getAttribute("data-step")), ["one", "two", "three"], "one li per step, in order");
  eq(lis.map((l) => l.textContent), ["✓One: done", "2Two: open", "3Three: locked"], "mark, name and status in words");
  eq(lis[1]?.getAttribute("data-status"), "open", "extra attributes reach the li");
  const links = nav.getElementsByTagName("a");
  eq(links.map((a) => a.getAttribute("href")), ["/app/x/one", "/app/x/two"], "only openable steps link");
  eq(withAttr(nav, "aria-current").map((a) => a.getAttribute("href")), ["/app/x/two"], "the current step is marked");
});

/** ADR-014: a step or button link whose path is not a safe URL becomes text, never a link. */
test("adr014_kit_never_links_an_unsafe_path", () => {
  freshDom();
  const nav = asFake(stepper([{ ...ITEMS[0]!, href: "javascript:alert(1)" }], { id: "s", label: "S" }));
  eq(nav.getElementsByTagName("a").length, 0, "no link in the stepper");
  const b = asFake(linkButton("javascript:alert(1)", "Go", "primary"));
  eq(b.localName, "span", "the button link is text");
  eq(asFake(linkButton("/app/next", "Go", "primary", { id: "next" })).getAttribute("href"), "/app/next", "a safe path links");
});

/** R-NF-03: a badge carries its words; the progress bar clamps its count and labels it with its text. */
test("r_nf_03_badge_and_progress_carry_their_words", () => {
  freshDom();
  eq(asFake(badge("validated", "success")).textContent, "validated", "the badge text");
  const p = asFake(progressBar(12, 9, "12 of 9", "pg"));
  const bar = p.getElementsByTagName("progress")[0];
  eq(bar?.getAttribute("value"), "9", "clamped to the maximum");
  eq(bar?.getAttribute("max"), "9", "the maximum");
  eq(bar?.getAttribute("aria-labelledby"), "pg-label", "labelled by its text");
  eq(asFake(progressBar(-3, 0, "none", "z")).getElementsByTagName("progress")[0]?.getAttribute("value"), "0", "never below zero");
});

// ---------------------------------------------------------------------------
// Parts that load on their own
// ---------------------------------------------------------------------------

const WORDS = { failed: "This part did not load.", retry: "Try again" };

/** R-NF-03: a part draws its content once its read answers, and is no longer busy. */
test("r_nf_03_section_draws_its_content_once_loaded", async () => {
  freshDom();
  const box = asFake(document.createElement("div"));
  const signal = new AbortController().signal;
  const got = await loadSection<string>(box as unknown as HTMLElement, {
    signal,
    words: WORDS,
    load: () => Promise.resolve("synthetic"),
    render: (v) => [badge(v, "info")],
  });
  eq(got, "synthetic", "the data");
  eq(box.textContent, "synthetic", "the content");
  eq(box.getAttribute("aria-busy"), null, "no longer busy");
});

/**
 * R-NF-03: a failed read shows its reason and Try again in that part
 * only, and Try again loads the part again. This is the onboarding
 * summary regression: one failed read used to blank the whole page.
 */
test("r_nf_03_section_failure_stays_in_its_part_and_retries", async () => {
  freshDom();
  const box = asFake(document.createElement("div"));
  const signal = new AbortController().signal;
  let calls = 0;
  const got = await loadSection<string>(box as unknown as HTMLElement, {
    signal,
    words: WORDS,
    load: (why) => {
      calls += 1;
      if (calls === 1) {
        why.textContent = "synthetic reason";
        return Promise.resolve(null);
      }
      return Promise.resolve("second");
    },
    render: (v) => [badge(v, "info")],
  });
  eq(got, null, "the first read failed");
  assert(box.textContent.includes(WORDS.failed) && box.textContent.includes("synthetic reason"), "the failure and its reason show");
  eq(withAttr(box, "data-load-failed", "true").length, 1, "one failure callout");
  eq(withAttr(box, "role", "alert").length, 0, "a load failure is not a page alert");
  const retry = withAttr(box, "data-retry", "true")[0];
  assert(retry !== undefined, "a Try again button");
  retry.click();
  await new Promise((r) => setTimeout(r, 0));
  eq(calls, 2, "Try again read once more");
  eq(box.textContent, "second", "the content after Try again");
});

/** R-NF-03: a read or render that throws counts as a failure, never as an exception of the page. */
test("r_nf_03_section_treats_a_throwing_read_as_a_failure", async () => {
  freshDom();
  const box = asFake(document.createElement("div"));
  const signal = new AbortController().signal;
  const got = await loadSection<string>(box as unknown as HTMLElement, {
    signal,
    words: WORDS,
    load: () => Promise.reject(new Error("synthetic")),
    render: (v) => [badge(v, "info")],
  });
  eq(got, null, "no data");
  eq(withAttr(box, "data-load-failed", "true").length, 1, "the failure shows");
  const thrower = await loadSection<string>(box as unknown as HTMLElement, {
    signal,
    words: WORDS,
    load: () => Promise.resolve("x"),
    render: () => {
      throw new Error("synthetic render");
    },
  });
  eq(thrower, null, "a throwing render is a failure");
});

/** ADR-014: once the person left the page, a late answer draws nothing. */
test("adr014_section_draws_nothing_after_the_page_is_left", async () => {
  freshDom();
  const box = asFake(document.createElement("div"));
  const ctl = new AbortController();
  let release: (v: string) => void = () => undefined;
  const pending = loadSection<string>(box as unknown as HTMLElement, {
    signal: ctl.signal,
    words: WORDS,
    load: () => new Promise<string>((r) => (release = r)),
    render: (v) => [badge(v, "info")],
  });
  const loading = box.textContent;
  ctl.abort();
  release("late");
  eq(await pending, null, "no data after leaving");
  eq(box.textContent, loading, "nothing drawn over the placeholder");
  eq(await loadSection<string>(box as unknown as HTMLElement, { signal: ctl.signal, words: WORDS, load: () => Promise.resolve("x"), render: () => [] }), null, "an aborted page loads nothing");
});

// ---------------------------------------------------------------------------
// Onboarding progress and stepper
// ---------------------------------------------------------------------------

function statuses(...set: readonly StepStatus[]): Record<string, StepStatus> {
  const out: Record<string, StepStatus> = {};
  ONBOARDING_STEPS.forEach((s, i) => {
    out[s] = set[i] ?? "locked";
  });
  return out;
}

/** R-TN-01: progress counts validated and skipped steps, and the next step is the first that has not passed. */
test("r_tn_01_onboarding_progress_and_next_step", () => {
  eq(progressOf({}), { done: 0, total: 9 }, "nothing read");
  eq(nextOpenStep({}), "organisation", "the first step when nothing is read");
  const mid = statuses("validated", "skipped", "validated", "saved");
  eq(progressOf(mid), { done: 3, total: 9 }, "skipped counts as done, saved does not");
  eq(nextOpenStep(mid), "domains_and_email", "the saved step needs the person");
  const all = statuses(...ONBOARDING_STEPS.map((): StepStatus => "validated"));
  eq(progressOf(all), { done: 9, total: 9 }, "every step");
  eq(nextOpenStep(all), null, "nothing left");
});

/** R-TN-01: the onboarding stepper keeps the e2e contract: `li[data-step][data-status]`, no link past the first open step, then the summary. */
test("r_tn_01_onboarding_stepper_keeps_the_step_contract", () => {
  freshDom();
  const nav = asFake(stepNav("domains_and_email", statuses("validated", "validated", "validated", "saved")));
  eq(nav.getAttribute("id"), "onboarding-steps", "the nav id");
  const lis = withAttr(nav, "data-step");
  eq(lis.map((l) => l.getAttribute("data-step")), [...ONBOARDING_STEPS], "one li per step in order");
  eq(lis.map((l) => l.getAttribute("data-status")), ["validated", "validated", "validated", "saved", "locked", "locked", "locked", "locked", "locked"], "statuses");
  eq(lis.map((l) => l.getElementsByTagName("a").length), [1, 1, 1, 1, 0, 0, 0, 0, 0], "links up to the open step only");
  const current = withAttr(nav, "aria-current", "page");
  eq(current.map((a) => a.getAttribute("href")), ["/app/admin/onboarding/domains_and_email"], "the current step");
  const links = nav.getElementsByTagName("a");
  eq(links[links.length - 1]?.getAttribute("href"), "/app/admin/onboarding/summary", "the summary comes last");
  const unread = asFake(stepNav("organisation", null));
  eq(unread.getElementsByTagName("a").map((a) => a.getAttribute("href")), ["/app/admin/onboarding/summary"], "before the read only the summary links");
  eq(withAttr(unread, "data-status").length, 0, "and no step has a status");
});

const ADMIN_1: AdminRow = { account: "41", handle: "synthetic-a1", verified: false };
const ADMIN_2: AdminRow = { account: "42", handle: "synthetic-a2", verified: false };

/** SoD-07, R-TN-01: with one tenant admin, a step page points to the summary, which holds the invitation. */
test("r_tn_01_step_page_points_to_the_second_admin_invitation", () => {
  freshDom();
  const el = secondAdminHint([ADMIN_1], false);
  assert(el !== null, "one admin gets the pointer");
  const hint = asFake(el);
  eq(hint.getAttribute("id"), "onboarding-second-admin", "the pointer id");
  eq(hint.getElementsByTagName("a").map((a) => a.getAttribute("href")), ["/app/admin/onboarding/summary"], "one link, to the summary");
  assert(hint.textContent.includes("second administrator"), "it names what is missing");
});

/** SoD-07: no pointer once two admins exist, on an open Administrators step, or when the read failed. */
test("r_tn_01_no_second_admin_pointer_when_not_needed", () => {
  freshDom();
  eq(secondAdminHint([ADMIN_1, ADMIN_2], false), null, "two admins");
  eq(secondAdminHint([ADMIN_1], true), null, "the open Administrators step has its own form");
  eq(secondAdminHint(null, false), null, "a failed read shows nothing");
  assert(secondAdminHint([], false) !== null, "no admin read yet still points there");
});
