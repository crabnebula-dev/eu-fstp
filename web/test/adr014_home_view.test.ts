// The parts of the home page "Your work" on the component kit
// (`home/view.ts`, `ui/kit.ts` `linkRows` and `metaLine`; ADR-014,
// R-NF-03, I-96, O-57). The e2e page contract (`e2e/navigation/support.ts`)
// is checked here without a cell: one `li` per piece of work with one
// `a[data-work]`, each card a `section` labelled by its `h2`, and the card
// ids unchanged. Every value here is synthetic.

import { HOME_LABELS } from "../src/home/messages.en.js";
import type { WorkItem } from "../src/home/model.js";
import { type HomeCard, applicantActs, cardElement, countWaits, otherRolesCard, plainLinks, primaryIndex, queueHealth, signatoryCard, stateLine } from "../src/home/view.js";
import { linkRows, metaLine } from "../src/ui/list.js";
import { type FakeElement, asFake, freshDom } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

function item(kind: WorkItem["kind"], href: string): WorkItem {
  return { kind, href, text: { id: "home.work.payment_review", args: {} }, group: "coordinator" };
}

const ITEMS: readonly WorkItem[] = [
  item("intake", "/app/calls/1/intake"),
  item("board", "/app/calls/1/board"),
  item("audit", "/app/programmes/1/audit"),
];

/** The `li` elements of `el`. */
function lis(el: FakeElement): FakeElement[] {
  return el.getElementsByTagName("li");
}

/** The class list of `el`, as words. */
function classes(el: FakeElement | undefined): string[] {
  return (el?.getAttribute("class") ?? "").split(" ").filter((c) => c !== "");
}

/** R-NF-03: each piece of work is one `li` with one link that carries its kind, in order. */
test("r_nf_03_home_card_keeps_one_item_and_one_work_link_per_piece_of_work", () => {
  freshDom();
  for (const primary of [false, true]) {
    const c = asFake(cardElement({ id: "home-coordinator", title: "Two to decide", intro: null, body: [], items: ITEMS, waiting: false }, primary));
    const items = lis(c);
    eq(items.length, 3, `three items (primary ${String(primary)})`);
    for (const li of items) {
      const links = li.getElementsByTagName("a");
      eq(links.length, 1, `one link in ${li.getAttribute("data-work-item") ?? "?"}`);
      eq(links[0]?.getAttribute("data-work"), li.getAttribute("data-work-item"), "the link carries the kind of its item");
    }
    eq(
      items.map((l) => l.getElementsByTagName("a")[0]?.getAttribute("href")),
      ITEMS.map((i) => i.href),
      `the order of the work (primary ${String(primary)})`,
    );
  }
});

/** R-NF-03: a card is a section labelled by its h2, whose id the e2e specs and the queue read. */
test("r_nf_03_home_card_is_a_section_named_by_its_heading", () => {
  freshDom();
  const c = asFake(cardElement({ id: "home-reviewer", title: "2 proposals need your score", intro: null, body: [], items: [ITEMS[0]!], waiting: false }, false));
  eq(c.localName, "section", "a section");
  eq(c.getAttribute("id"), "home-reviewer", "its id");
  eq(c.getAttribute("aria-labelledby"), "home-reviewer-heading", "labelled by its heading");
  const h2 = c.getElementsByTagName("h2")[0];
  eq(h2?.getAttribute("id"), "home-reviewer-heading", "the heading id");
  eq(h2?.textContent, "2 proposals need your score", "the heading text");
  eq(classes(c).includes("home-card--primary"), false, "not the primary card");
  eq(c.textContent.includes("Start here"), false, "no kicker");
});

/** R-NF-03: the primary card says "Start here" and makes its first piece of work a primary button, first. */
test("r_nf_03_home_primary_card_leads_with_its_first_piece_of_work", () => {
  freshDom();
  const c = asFake(cardElement({ id: "home-coordinator", title: "T", intro: null, body: [], items: ITEMS, waiting: false }, true));
  eq(classes(c).includes("home-card--primary"), true, "the primary card");
  eq(c.textContent.includes("Start here"), true, "the kicker in words");
  const links = c.getElementsByTagName("a");
  eq(classes(links[0]).includes("ui-button--primary"), true, "the first link is the primary button");
  eq(links.slice(1).map((a) => classes(a).includes("ui-button--primary")), [false, false], "the others are rows");
  eq(links[0]?.getAttribute("data-work"), "intake", "the first piece of work");
});

/** R-NF-03: the line under the heading shows only when there is one. */
test("r_nf_03_home_card_intro_shows_only_when_given", () => {
  freshDom();
  const withIntro = asFake(cardElement({ id: "home-x", title: "T", intro: "Read each one." as never, body: [], items: [], waiting: false }, false));
  eq(withIntro.descendants().filter((e) => classes(e).includes("ui-card__description")).map((e) => e.textContent), ["Read each one."], "the intro");
  const without = asFake(cardElement({ id: "home-y", title: "T", intro: null, body: [], items: [], waiting: false }, false));
  eq(without.descendants().filter((e) => classes(e).includes("ui-card__description")).length, 0, "no intro element");
  eq(lis(without).length, 0, "no rows for no work");
});

/** ADR-014: a work or plain link whose path is not a safe URL is text, never a link. */
test("adr014_home_rows_never_link_an_unsafe_path", () => {
  freshDom();
  const bad = item("intake", "javascript:alert(1)");
  for (const primary of [false, true]) {
    const c = asFake(cardElement({ id: "home-z", title: "T", intro: null, body: [], items: [bad, ITEMS[1]!], waiting: false }, primary));
    eq(c.getElementsByTagName("a").map((a) => a.getAttribute("href")), ["/app/calls/1/board"], `only the safe path links (primary ${String(primary)})`);
    eq(lis(c).length, 2, "the unsafe item still shows");
  }
  const rows = asFake(linkRows([{ href: "//evil.example/x", text: "Away" }, { href: "/app/ok", text: "Ok" }]));
  eq(rows.getElementsByTagName("a").map((a) => a.textContent), ["Ok"], "linkRows refuses another origin");
  const plain = asFake(plainLinks([{ href: "data:text/html,x", text: "D" as never, work: "system" }]));
  eq(plain.getElementsByTagName("a").length, 0, "plainLinks refuses a data URL");
});

/** I-96, R-NF-03: a proposal's state shows in words beside its formal name and number. */
test("i96_home_state_line_names_the_state_its_formal_name_and_the_proposal", () => {
  freshDom();
  const line = asFake(stateLine("STAGE2", "Stage 2 questions", "1001"));
  eq(line.getAttribute("data-state"), "STAGE2", "the state for the specs");
  eq(
    line.children.map((c) => c.textContent),
    ["Stage 2 questions", "Formal state: STAGE2", "Proposal 1001"],
    "badge, formal state and number, as separate parts",
  );
  eq(classes(asFake(metaLine(["a"]))), ["ui-meta"], "the meta line class");
});

/** O-57: queue health holds counts per state only, sorted, with an empty message when there is none. */
test("adr014_o57_home_queue_health_counts_per_state_only", () => {
  freshDom();
  const q = asFake(queueHealth(new Map([["SUBMITTED", 2], ["STAGE1", 3]])));
  eq(q.getAttribute("id"), "home-queue", "its id");
  eq(q.getElementsByTagName("h2")[0]?.textContent, "Queue health", "its heading");
  const cells = q.getElementsByTagName("td").map((t) => t.textContent);
  eq(cells, ["Stage 1 evaluation (STAGE1)", "3", "Submitted (SUBMITTED)", "2"], "sorted by state, in words with the hidden formal name, counts only");
  const empty = asFake(queueHealth(new Map()));
  eq(empty.getElementsByTagName("table").length, 0, "no table when empty");
  const state = empty.descendants().filter((e) => e.getAttribute("data-empty-state") !== null);
  eq(state.length, 1, "one shared empty state");
  eq(state[0]?.textContent, `${HOME_LABELS["home.queue.empty_title"]}${HOME_LABELS["home.queue.empty"]}`, "the empty heading and message");
});

/** NOTE 5: signatory and other roles are named without a link, and absent when the caller has none. */
test("adr014_note5_home_signatory_and_other_roles_name_roles_without_links", () => {
  freshDom();
  eq(signatoryCard([]).length, 0, "no signatory card");
  eq(otherRolesCard([]).length, 0, "no other-roles card");
  const s = asFake(signatoryCard(["programme_manager"])[0]!);
  eq(s.getAttribute("id"), "home-signatory", "its id");
  eq(lis(s).map((l) => l.getAttribute("data-signatory")), ["programme_manager"], "one item per role");
  eq(s.getElementsByTagName("a").length, 0, "no link");
  const o = asFake(otherRolesCard([{ role: "irc_member", name: { id: "home.programme.name", args: { name: "Synthetic Calls" } } }])[0]!);
  eq(o.getAttribute("id"), "home-other", "its id");
  eq(lis(o).map((l) => l.textContent), ["IRC member in Synthetic Calls. This release has no page for this role yet."], "the role in words");
  eq(o.getElementsByTagName("a").length, 0, "no link");
});

/** A per-programme piece of work of programme `id`, named `name` (or untitled). */
function underProgramme(kind: WorkItem["kind"], href: string, row: string, id: string, name: string | null): WorkItem {
  return {
    kind,
    href,
    text: { id: row, args: {} },
    group: "programme",
    programme: { id, name: name === null ? { id: "home.programme.unnamed", args: {} } : { id: "home.programme.name", args: { name } } },
  };
}

/** R-NF-04: the links of one programme sit under its name as a heading, each named by its page alone. */
test("r_nf_04_home_groups_programme_links_under_the_programme_name", () => {
  freshDom();
  const items = [
    item("board", "/app/calls/1/board"),
    underProgramme("setup", "/app/programmes/5/setup/programme", "home.row.setup", "5", "Synthetic Calls"),
    underProgramme("studio", "/app/programmes/5/studio", "home.row.studio", "5", "Synthetic Calls"),
    underProgramme("team", "/app/programmes/6/team", "home.row.team", "6", null),
  ];
  const c = asFake(cardElement({ id: "home-programme", title: "Programme management", intro: null, body: [], items, waiting: false }, false));
  const groups = c.descendants().filter((e) => e.getAttribute("data-programme") !== null);
  eq(groups.map((g) => g.getAttribute("data-programme")), ["5", "6"], "one group per programme, in order");
  eq(groups.map((g) => g.getElementsByTagName("h3")[0]?.textContent), ["Synthetic Calls", "Untitled programme"], "the name as the heading");
  eq(groups.map((g) => lis(g).map((l) => l.textContent)), [["Set-up wizard", "Programme editor"], ["Team"]], "plain rows");
  eq(lis(c).length, 4, "every piece of work is still one row");
  assert(!c.textContent.includes("programme 5") && !c.textContent.includes("programme 6"), "no programme number");
});

/** R-NF-04: a per-programme piece of work as the primary button names its programme, since no heading stands above it. */
test("r_nf_04_home_primary_programme_link_names_the_programme", () => {
  freshDom();
  const first = underProgramme("setup", "/app/programmes/5/setup/programme", "home.row.setup", "5", "Synthetic Calls");
  const c = asFake(cardElement({ id: "home-programme", title: "T", intro: null, body: [], items: [first], waiting: false }, true));
  eq(c.getElementsByTagName("a").map((a) => a.textContent), ["Set-up wizard: Synthetic Calls"], "the row and the name");
  eq(c.descendants().filter((e) => e.getAttribute("data-programme") !== null).length, 0, "no empty programme group");
});

/** A card for `primaryIndex`, with or without work waiting. */
function waitingCard(id: string, waiting: boolean): HomeCard {
  return { id, title: "T", intro: null, body: [], items: [], waiting };
}

/** R-NF-03: the primary card is the first with work waiting, so an empty queue never says "Start here". */
test("r_nf_03_home_primary_card_is_the_first_with_work_waiting", () => {
  eq(primaryIndex([waitingCard("a", true), waitingCard("b", true)]), 0, "the first of two waiting cards");
  eq(primaryIndex([waitingCard("a", false), waitingCard("b", true)]), 1, "a card with nothing to do is passed over");
  eq(primaryIndex([waitingCard("a", false), waitingCard("b", false)]), -1, "nothing waits: no primary card");
  eq(primaryIndex([]), -1, "no cards");
});

/** R-NF-03: a count card waits only for a count above zero; a failed read (null) waits for nothing. */
test("r_nf_03_home_count_waits_only_above_zero", () => {
  eq([countWaits(3), countWaits(1), countWaits(0), countWaits(null)], [true, true, false, false], "3, 1, 0 and a failed read");
});

/** R-NF-03: an own proposal waits for its applicant in draft, Stage 2 and negotiation only. */
test("r_nf_03_home_proposal_waits_while_its_applicant_acts", () => {
  eq(["DRAFT", "STAGE2", "NEGOTIATION"].map(applicantActs), [true, true, true], "the applicant has the next step");
  eq(["SUBMITTED", "NOT_SELECTED", "WITHDRAWN", "GRANTED", "COMPLETED"].map(applicantActs), [false, false, false, false, false], "someone else acts, or the proposal is closed");
  eq(applicantActs(""), false, "an unknown state waits for nothing");
});
