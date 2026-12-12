// The parts of the home page `/app/`, built on the component kit
// (`ui/`, ADR-014). Each function here draws what it is given and
// reads nothing, so `page.ts` keeps the reads and the tests can build
// every part without a cell.
//
// The page contract of the e2e specs holds here (`e2e/navigation/support.ts`):
// every piece of work is one `li` of `#home-work` with one link
// `a[data-work="<kind>"]` that names the work, each card is a `section`
// labelled by its `h2`, and the ids of the cards stay as they were.

import { anyStateWords, stateBadge } from "../ui/format.js";
import { type Child, h } from "../core/dom.js";
import type { Label } from "../core/i18n.js";
import { button } from "../ui/button.js";
import { badge, emptyState } from "../ui/feedback.js";
import { card } from "../ui/layout.js";
import { type LinkRow, linkRows, metaLine } from "../ui/list.js";
import type { Text, WorkItem } from "./model.js";
import { homeLabel } from "./nav.js";

/** One card of the home page: its heading, what it says and its links. */
export interface HomeCard {
  readonly id: string;
  readonly title: Label | string;
  /** One line under the heading, or null. */
  readonly intro: Label | null;
  /** More parts above the links, such as a proposal's state. */
  readonly body: readonly Child[];
  readonly items: readonly WorkItem[];
  /**
   * Whether something waits for the person on this card: a count above
   * zero, or an own proposal in a state where its applicant acts. Only a
   * card with work waiting can be the primary card.
   */
  readonly waiting: boolean;
}

/** The proposal states in which the applicant has the next step. */
const APPLICANT_ACTS: ReadonlySet<string> = new Set(["DRAFT", "STAGE2", "NEGOTIATION"]);

/** Whether the applicant of a proposal in `state` has the next step. */
export function applicantActs(state: string): boolean {
  return APPLICANT_ACTS.has(state);
}

/** Whether a count read for a card shows work waiting. A failed read (null) shows none. */
export function countWaits(n: number | null): boolean {
  return n !== null && n > 0;
}

/**
 * The index of the primary card: the first card with work waiting, or
 * -1 when nothing waits, so no card says "Start here" for nothing.
 */
export function primaryIndex(cards: readonly HomeCard[]): number {
  return cards.findIndex((c) => c.waiting);
}

/** The id of a card's heading. */
export function headingId(cardId: string): string {
  return `${cardId}-heading`;
}

/**
 * The rows of `items` in order. The links of one programme follow its
 * name as a heading, each named by its page alone (R-NF-04).
 */
function workRows(items: readonly WorkItem[]): HTMLElement[] {
  const out: HTMLElement[] = [];
  const plain: WorkItem[] = [];
  const byProgramme = new Map<string, WorkItem[]>();
  for (const i of items) {
    if (i.programme === undefined) {
      plain.push(i);
    } else {
      const list = byProgramme.get(i.programme.id);
      if (list === undefined) byProgramme.set(i.programme.id, [i]);
      else list.push(i);
    }
  }
  if (plain.length > 0) out.push(linkRows(plain.map(workRow)));
  for (const [id, list] of byProgramme) {
    const name = list[0]?.programme?.name;
    if (name === undefined) continue;
    out.push(
      h("div", { class: "home-programme", "data-programme": id }, [
        h("h3", { class: "home-programme__name" }, [homeLabel(name.id, name.args)]),
        linkRows(list.map(workRow)),
      ]),
    );
  }
  return out;
}

/** The row of one piece of work. */
function workRow(i: WorkItem): LinkRow {
  return {
    href: i.href,
    text: homeLabel(i.text.id, i.text.args),
    attrs: { "data-work": i.kind },
    itemAttrs: { "data-work-item": i.kind },
  };
}

/** Plain rows of text, for things that have no page yet. */
function textRows(items: readonly { readonly text: string; readonly attrs?: Readonly<Record<string, string>> }[]): HTMLElement {
  return h(
    "ul",
    { class: "ui-links ui-links--plain" },
    items.map((i) => h("li", { ...(i.attrs ?? {}) }, [h("span", { class: "ui-links__item" }, [i.text])])),
  );
}

/**
 * A card element. The primary card (`primaryIndex`) says "Start here"
 * beside its heading, and its first piece of work is a primary button
 * above the other links. Each piece of work stays one `li` with one link.
 */
export function cardElement(c: HomeCard, primary: boolean): HTMLElement {
  const first = primary ? c.items[0] : undefined;
  const rest = first === undefined ? c.items : c.items.slice(1);
  const body: Child[] = [...c.body];
  if (first !== undefined) {
    const own = homeLabel(first.text.id, first.text.args);
    // A per-programme piece of work as the primary button names its
    // programme too, since no programme heading stands above it.
    const p = first.programme;
    const label = p === undefined ? own : homeLabel("home.row.in_programme", { row: own, name: homeLabel(p.name.id, p.name.args) });
    body.push(
      h("ul", { class: "ui-actions" }, [
        h("li", { "data-work-item": first.kind }, [
          button({ kind: "link", href: first.href, label, variant: "primary", data: { "data-work": first.kind } }),
        ]),
      ]),
    );
  }
  body.push(...workRows(rest));
  return card({
    id: c.id,
    extraClass: primary ? "home-card home-card--primary" : "home-card",
    title: c.title,
    titleId: headingId(c.id),
    ...(primary ? { aside: [badge({ tone: "info", text: homeLabel("home.primary.kicker") })] } : {}),
    ...(c.intro === null ? {} : { description: c.intro }),
    body,
  });
}

/** The state of a proposal with its formal name beside it, and its number (I-96, R-NF-03). */
export function stateLine(state: string, stateText: string, proposal: string): HTMLElement {
  return metaLine(
    [
      badge({ tone: "info", text: stateText }),
      h("span", { class: "state-name" }, [homeLabel("home.formal_state", { state })]),
      h("span", { class: "pid" }, [homeLabel("home.proposal", { id: proposal })]),
    ],
    { "data-state": state },
  );
}

/** Links that are not work items, such as the organisation settings, as rows. */
export function plainLinks(rows: readonly { readonly href: string; readonly text: Label; readonly work?: string }[]): HTMLElement {
  return linkRows(rows.map((r) => ({ href: r.href, text: r.text, ...(r.work === undefined ? {} : { attrs: { "data-work": r.work } }) })));
}

/** The queue health card: the count of proposals per state, with no title or applicant data (O-57). */
export function queueHealth(queue: ReadonlyMap<string, number>): HTMLElement {
  const rows = [...queue.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const body =
    rows.length === 0
      ? emptyState({ title: homeLabel("home.queue.empty_title"), text: homeLabel("home.queue.empty") })
      : h("table", { class: "ui-table" }, [
          h("caption", {}, [homeLabel("home.queue.caption")]),
          h("thead", {}, [
            h("tr", {}, [
              h("th", { scope: "col" }, [homeLabel("home.queue.state")]),
              h("th", { scope: "col", class: "ui-table__num" }, [homeLabel("home.queue.count")]),
            ]),
          ]),
          h(
            "tbody",
            {},
            rows.map(([state, n]) =>
              h("tr", { "data-state": state }, [h("td", {}, [stateBadge(state, anyStateWords(state) ?? state)]), h("td", { class: "ui-table__num" }, [String(n)])]),
            ),
          ),
        ]);
  const el = card({
    id: "home-queue",
    extraClass: "home-card",
    title: homeLabel("home.queue.title"),
    titleId: "home-queue-heading",
    description: homeLabel("home.queue.intro"),
    body: [body],
  });
  return el;
}

/** The roles this release has no page for, named without a link. */
export function otherRolesCard(other: readonly { readonly role: string; readonly name: Text }[]): HTMLElement[] {
  if (other.length === 0) {
    return [];
  }
  const el = card({
    id: "home-other",
    extraClass: "home-card",
    title: homeLabel("home.other.title"),
    titleId: "home-other-heading",
    body: [
      textRows(
        other.map((o) => ({ text: homeLabel("home.other.item", { role: homeLabel(`role.${o.role}`), name: homeLabel(o.name.id, o.name.args) }) })),
      ),
    ],
  });
  return [el];
}

/**
 * The tenant-wide signatory roles of the caller (NOTE 5). What they
 * approve has no page until M5, so each role is named without a link.
 */
export function signatoryCard(roles: readonly string[]): HTMLElement[] {
  if (roles.length === 0) {
    return [];
  }
  const el = card({
    id: "home-signatory",
    extraClass: "home-card",
    title: homeLabel("home.signatory.title"),
    titleId: "home-signatory-heading",
    description: homeLabel("home.signatory.later"),
    body: [
      textRows(
        roles.map((role) => ({
          text: homeLabel("home.signatory.item", { role: homeLabel(`role.${role}`) }),
          attrs: { "data-signatory": role },
        })),
      ),
    ],
  });
  return [el];
}
