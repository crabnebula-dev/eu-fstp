// Lists of things a person can open (ADR-014, R-NF-03): rows of links,
// resource lists whose rows hold a title link, facts, a state badge
// and actions, and data tables of records with their row actions. The
// title is the one link of a row; actions are separate buttons after
// it, never inside the link.

import { type Child, h, safeUrl } from "../core/dom.js";
import { button } from "./button.js";
import { type BadgeProps, type EmptyStateOptions, badge, emptyState } from "./feedback.js";
import { type MenuAction, actionMenu } from "./menu.js";
import { type Hooks, type Text, hookAttrs } from "./types.js";

/** One row of `linkRows`. */
export interface LinkRow {
  readonly href: string;
  readonly text: string;
  /** More attributes for the link, such as `data-work`. */
  readonly attrs?: Readonly<Record<string, string>>;
  /** More attributes for the `li`. */
  readonly itemAttrs?: Readonly<Record<string, string>>;
}

/**
 * A list of links, one per row, each row a whole click target with its
 * text. A row whose `href` is not a safe URL shows its text without a
 * link, so a bad path never becomes one.
 */
export function linkRows(rows: readonly LinkRow[], attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  return h(
    "ul",
    { ...attrs, class: "ui-links" },
    rows.map((r) => {
      const safe = safeUrl(r.href);
      const inner =
        safe === null
          ? h("span", { ...(r.attrs ?? {}), class: "ui-links__item" }, [r.text])
          : h("a", { ...(r.attrs ?? {}), href: safe, class: "ui-links__item" }, [r.text]);
      return h("li", { ...(r.itemAttrs ?? {}) }, [inner]);
    }),
  );
}

/** A row of small facts, such as a state badge and an id, with gaps between them. */
export function metaLine(children: readonly Child[], attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  return h("p", { ...attrs, class: "ui-meta" }, children);
}

/** One row of `resourceList`. Its hooks go on the `li`. */
export interface ResourceItemProps extends Hooks {
  /** The row's name. A server value, such as a call title, is shown as text only. */
  readonly title: string;
  /** The row's page. Without it, or when it is not a safe URL, the title is plain text. */
  readonly href?: string;
  /** Small facts under the title. */
  readonly meta?: readonly Child[];
  readonly badge?: BadgeProps;
  /** Buttons after the title, never inside its link. */
  readonly actions?: readonly HTMLElement[];
}

/** One row of a resource list. */
export function resourceItem(p: ResourceItemProps): HTMLElement {
  const safe = p.href === undefined ? null : safeUrl(p.href);
  const title =
    safe === null
      ? h("span", { class: "ui-resource-item__title" }, [p.title])
      : h("a", { href: safe, class: "ui-resource-item__title" }, [p.title]);
  const main: Child[] = [title];
  if (p.meta !== undefined && p.meta.length > 0) main.push(h("span", { class: "ui-rows__meta" }, p.meta));
  const row: Child[] = [h("div", { class: "ui-rows__main" }, main)];
  if (p.badge !== undefined) row.push(badge(p.badge));
  if (p.actions !== undefined && p.actions.length > 0) {
    row.push(h("div", { class: "ui-resource-item__actions" }, p.actions));
  }
  return h("li", { ...hookAttrs(p), class: "ui-resource-item" }, row);
}

/** What `resourceList` builds. */
export interface ResourceListProps<T> extends Hooks {
  /** The list's accessible name. */
  readonly label: Text;
  readonly items: readonly T[];
  readonly item: (t: T) => ResourceItemProps;
  /** What an empty list shows instead. */
  readonly empty: EmptyStateOptions;
}

/**
 * A `ul` named by `label`, one row per item. With no item it is the
 * empty state instead, and the list's hooks go on that.
 */
export function resourceList<T>(p: ResourceListProps<T>): HTMLElement {
  if (p.items.length === 0) {
    return emptyState({ ...p.empty, attrs: { ...p.empty.attrs, ...hookAttrs(p) } });
  }
  return h("ul", { ...hookAttrs(p), class: "ui-rows ui-resource-list", "aria-label": p.label }, p.items.map((t) => resourceItem(p.item(t))));
}

/** A missing value: a muted dash on screen, `words` (such as "Not set") for assistive technology. */
export function missingValue(words: Text): HTMLElement {
  return h("span", { class: "ui-missing" }, [h("span", { "aria-hidden": "true" }, ["–"]), h("span", { class: "sr-only" }, [words])]);
}

/** The first cell of a row: its name, and a muted detail such as an email under it. */
export interface PrimaryCell {
  /** A server value, shown as text only. Null shows the missing dash. */
  readonly title: string | null;
  readonly detail?: string | null;
}

/** One column of a data table after the primary one. */
export interface DataColumn<T> {
  readonly header: Text;
  /** The cell's content. An empty list shows the missing dash. */
  readonly cell: (row: T) => readonly Child[];
  /** `badges` lays the content out as a wrapping row, such as status and role badges. */
  readonly kind?: "text" | "badges";
}

/** The trailing actions of each row. */
export interface DataRowActions<T> {
  /** The header of the actions column, read by assistive technology only. */
  readonly header: Text;
  /** The words of the menu button when a row has two actions or more. */
  readonly menuLabel: Text;
  /** The menu button's accessible name for `row`, naming the row. */
  readonly menuName: (row: T) => Text;
  readonly of: (row: T) => readonly MenuAction[];
  readonly onFailure: (e: unknown) => void;
}

/** What `dataTable` builds. Its hooks go on the `table`. */
export interface DataTableProps<T> extends Hooks {
  readonly caption: Text;
  readonly primary: { readonly header: Text; readonly cell: (row: T) => PrimaryCell };
  readonly columns: readonly DataColumn<T>[];
  readonly rows: readonly T[];
  /** The hooks of each `tr`. */
  readonly rowHooks?: (row: T) => Hooks;
  readonly actions?: DataRowActions<T>;
  /** The words a missing value stands for, for assistive technology. */
  readonly missing: Text;
  /** What an empty table shows instead, with the table's hooks. */
  readonly empty: EmptyStateOptions;
}

/** The actions cell of one row: nothing, one small button, or a menu of two or more. */
function rowActions<T>(a: DataRowActions<T>, row: T): HTMLElement {
  const actions = a.of(row);
  const only = actions.length === 1 ? actions[0] : undefined;
  let content: Child[] = [];
  if (only !== undefined) {
    const variant = only.danger === true ? "danger" : "secondary";
    content = [button({ ...only, kind: "action", variant, size: "small", onFailure: a.onFailure })];
  } else if (actions.length > 1) {
    content = [actionMenu({ label: a.menuLabel, name: a.menuName(row), actions, onFailure: a.onFailure })];
  }
  return h("td", { class: "ui-table__actions" }, content);
}

/**
 * A table of records: a primary cell with the name and a muted detail,
 * further columns, and the row's actions in one trailing cell. One
 * action is a small button; two or more open a menu. Under 640 px each
 * row stacks as a card (`site/ui.css`). With no row it is the empty
 * state instead.
 */
export function dataTable<T>(p: DataTableProps<T>): HTMLElement {
  if (p.rows.length === 0) {
    return emptyState({ ...p.empty, attrs: { ...p.empty.attrs, ...hookAttrs(p) } });
  }
  const heads: Child[] = [h("th", { scope: "col" }, [p.primary.header]), ...p.columns.map((c) => h("th", { scope: "col" }, [c.header]))];
  if (p.actions !== undefined) heads.push(h("th", { scope: "col", class: "ui-table__actions" }, [h("span", { class: "sr-only" }, [p.actions.header])]));
  const body = p.rows.map((row) => {
    const prime = p.primary.cell(row);
    const name = prime.title === null ? missingValue(p.missing) : h("span", { class: "ui-table__title", title: prime.title }, [prime.title]);
    const lines: Child[] = [name];
    if (prime.detail !== undefined) {
      lines.push(prime.detail === null ? h("span", { class: "ui-table__detail" }, [missingValue(p.missing)]) : h("span", { class: "ui-table__detail", title: prime.detail }, [prime.detail]));
    }
    const cells: Child[] = [h("th", { scope: "row", class: "ui-table__primary" }, lines)];
    for (const c of p.columns) {
      const content = c.cell(row);
      const inner = content.length === 0 ? [missingValue(p.missing)] : content;
      cells.push(h("td", { class: c.kind === "badges" ? "ui-table__badges" : "ui-table__cell", "data-label": c.header }, inner));
    }
    if (p.actions !== undefined) cells.push(rowActions(p.actions, row));
    return h("tr", hookAttrs(p.rowHooks === undefined ? {} : p.rowHooks(row)), cells);
  });
  return h("table", { ...hookAttrs(p), class: "ui-table ui-data-table" }, [
    h("caption", {}, [p.caption]),
    h("thead", {}, [h("tr", {}, heads)]),
    h("tbody", {}, body),
  ]);
}

/** One row of `factRows`. Its hooks go on the `li`. */
export interface FactRow extends Hooks {
  /** What the row is about, such as "Backups". A server value is shown as text only. */
  readonly label: string;
  /** The state in words beside the label. */
  readonly badge?: BadgeProps;
  /** The fact itself: a sentence, a value or a time. */
  readonly value?: readonly Child[];
  /** A muted line under the value, such as who acts. */
  readonly detail?: readonly Child[];
  /** Buttons at the end of the row, never inside its text. */
  readonly actions?: readonly HTMLElement[];
}

/** What `factRows` builds. */
export interface FactRowsProps extends Hooks {
  /** The list's accessible name. */
  readonly label: Text;
  readonly rows: readonly FactRow[];
}

/**
 * Facts one per row: the label with its state badge on one line, the
 * fact under it and a muted detail last. A `ul` named by `label`, ruled
 * between rows, with no box around it.
 */
export function factRows(p: FactRowsProps): HTMLElement {
  return h(
    "ul",
    { ...hookAttrs(p), class: "ui-facts", "aria-label": p.label },
    p.rows.map((r) => {
      const parts: Child[] = [h("span", { class: "ui-fact__label" }, [r.label])];
      if (r.badge !== undefined) parts.push(h("span", { class: "ui-fact__badge" }, [badge(r.badge)]));
      if (r.value !== undefined && r.value.length > 0) parts.push(h("p", { class: "ui-fact__value" }, r.value));
      if (r.detail !== undefined && r.detail.length > 0) parts.push(h("p", { class: "ui-fact__detail" }, r.detail));
      if (r.actions !== undefined && r.actions.length > 0) parts.push(h("div", { class: "ui-fact__actions" }, r.actions));
      return h("li", { ...hookAttrs(r), class: "ui-fact" }, parts);
    }),
  );
}

/** One row of `keyFacts`. Its hooks go on the value, the `dd`. */
export interface KeyFact extends Hooks {
  readonly label: string;
  /** The value. A server value is shown as text only. */
  readonly value: readonly Child[];
}

/** What `keyFacts` builds. Its hooks go on the `dl`. */
export interface KeyFactsProps extends Hooks {
  readonly rows: readonly KeyFact[];
}

/**
 * Key facts as rows of a two-column `dl`: the label on the left, the
 * value on the right, wrapping under 480 px (`site/ui.css` `dl.facts`).
 */
export function keyFacts(p: KeyFactsProps): HTMLElement {
  return h(
    "dl",
    { ...hookAttrs(p), class: "facts" },
    p.rows.flatMap((r) => [h("dt", {}, [r.label]), h("dd", hookAttrs(r), r.value)]),
  );
}
