// The parts of the home page `/app/`, built on the component kit
// (`ui/kit.ts`, ADR-014). Each function here draws what it is given and
// reads nothing, so `page.ts` keeps the reads and the tests can build
// every part without a cell.
//
// The page contract of the e2e specs holds here (`e2e/navigation/support.ts`):
// every piece of work is one `li` of `#home-work` with one link
// `a[data-work="<kind>"]` that names the work, each card is a `section`
// labelled by its `h2`, and the ids of the cards stay as they were.

import { type Child, h } from "../core/dom.js";
import type { Label } from "../core/i18n.js";
import { badge, card, linkButton, linkRows, metaLine, type LinkRow } from "../ui/kit.js";
import type { WorkItem } from "./model.js";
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
}

/** The id of a card's heading. */
export function headingId(cardId: string): string {
  return `${cardId}-heading`;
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
 * A card element. The primary card, the first one, says "Start here"
 * beside its heading, and its first piece of work is a primary button
 * above the other links. Each piece of work stays one `li` with one link.
 */
export function cardElement(c: HomeCard, primary: boolean): HTMLElement {
  const first = primary ? c.items[0] : undefined;
  const rest = first === undefined ? c.items : c.items.slice(1);
  const body: Child[] = [...c.body];
  if (first !== undefined) {
    const row = workRow(first);
    body.push(
      h("ul", { class: "ui-actions" }, [
        h("li", { ...(row.itemAttrs ?? {}) }, [linkButton(row.href, row.text, "primary", row.attrs ?? {})]),
      ]),
    );
  }
  if (rest.length > 0) {
    body.push(linkRows(rest.map(workRow)));
  }
  return card({
    id: c.id,
    extraClass: primary ? "home-card home-card--primary" : "home-card",
    title: c.title,
    titleId: headingId(c.id),
    ...(primary ? { aside: [badge(homeLabel("home.primary.kicker"), "info")] } : {}),
    ...(c.intro === null ? {} : { description: c.intro }),
    body,
  });
}

/** The state of a proposal with its formal name beside it, and its number (I-96, R-NF-03). */
export function stateLine(state: string, stateText: string, proposal: string): HTMLElement {
  return metaLine(
    [
      badge(stateText, "info"),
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
      ? h("p", {}, [homeLabel("home.queue.empty")])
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
              h("tr", {}, [h("td", { class: "state-name" }, [state]), h("td", { class: "ui-table__num" }, [String(n)])]),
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
export function otherRolesCard(other: readonly { readonly role: string; readonly programme: string }[]): HTMLElement[] {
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
        other.map((o) => ({ text: homeLabel("home.other.item", { role: homeLabel(`role.${o.role}`), programme: o.programme }) })),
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
