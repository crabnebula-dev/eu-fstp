// What a page says back (ADR-014, R-NF-03): badges, banners, the alert
// and status regions, and the empty state of a list.
//
// A state is never shown by colour alone: a badge and a banner always
// carry their words. The alert region holds refusals of what the person
// did; the status region holds the outcome of an action, spoken politely.

import { type IconName, icon } from "../auth/icons.js";
import { type Child, h } from "../core/dom.js";
import { type Hooks, type Text, type Tone, hookAttrs } from "./types.js";

/** What `badge` shows. */
export interface BadgeProps extends Hooks {
  readonly tone: Tone;
  /** The state in words. A server value is shown as text only. */
  readonly text: string;
}

/** A small label that names a state in words, toned by `tone`. */
export function badge(p: BadgeProps): HTMLElement {
  return h("span", { ...hookAttrs(p), class: `ui-badge ui-badge--${p.tone}` }, [p.text]);
}

/** What `banner` shows. */
export interface BannerProps extends Hooks {
  readonly tone: Tone;
  readonly title?: Text;
  readonly body: readonly Child[];
  /**
   * How assistive technology hears it: `polite` is a `role="status"`,
   * `assertive` a `role="alert"`. Defaults to `off`, read in place.
   */
  readonly live?: "off" | "polite" | "assertive";
}

/** A boxed message with an optional title above its body. */
export function banner(p: BannerProps): HTMLElement {
  const attrs: Record<string, string> = { ...hookAttrs(p), class: `ui-callout ui-callout--${p.tone}` };
  if (p.live === "polite") attrs["role"] = "status";
  if (p.live === "assertive") attrs["role"] = "alert";
  const title = p.title === undefined ? [] : [h("p", { class: "ui-callout__title" }, [p.title])];
  return h("div", attrs, [...title, ...p.body]);
}

/** A page's alert region and how to fill it. */
export interface AlertRegion {
  readonly root: HTMLElement;
  /** Shows `children`, replacing what was shown, so the new words are announced. */
  show(children: readonly Child[]): void;
  /** Empties and hides the region. */
  clear(): void;
  /** Whether the region shows something. */
  shown(): boolean;
}

/** A `role="alert"` region, hidden while it is empty. */
export function alertRegion(p: Hooks = {}): AlertRegion {
  const root = h("div", { ...hookAttrs(p), role: "alert", class: "ui-alert", hidden: true });
  return {
    root,
    show(children) {
      root.replaceChildren(...children);
      root.hidden = children.length === 0;
    },
    clear() {
      root.replaceChildren();
      root.hidden = true;
    },
    shown() {
      return !root.hidden;
    },
  };
}

/** A `role="status"` region whose `data-status` names the outcome, `idle` at first. */
export function statusRegion(p: Hooks = {}): HTMLElement {
  return h("p", { ...hookAttrs(p), role: "status", class: "ui-status", "data-status": "idle" });
}

/** Sets the outcome and the words of a status region. */
export function setStatus(el: HTMLElement, status: string, message: string): void {
  el.setAttribute("data-status", status);
  el.textContent = message;
}

/** What `emptyState` shows. */
export interface EmptyStateOptions {
  /** A decorative icon from the shipped Lucide subset (`auth/icons.ts`). */
  readonly icon?: IconName;
  /** A short heading: what is empty. */
  readonly title: string;
  /** One muted sentence: why it is empty, and what to do next if anything. */
  readonly text: string;
  /** Up to two actions, the primary first, as `button` builds them. More are left out. */
  readonly actions?: readonly HTMLElement[];
  /** The hooks of the root, such as its `id`. The kit class wins over a caller class. */
  readonly attrs?: Readonly<Record<string, string>>;
}

/**
 * An empty list: a bordered card, centred, with an optional icon, a
 * short heading, one muted sentence and up to two actions. It carries
 * `data-empty-state`, so a page and a test find it the same way. It has
 * no live role: it is read where it stands.
 */
export function emptyState(opts: EmptyStateOptions): HTMLElement {
  const parts: Child[] = [];
  if (opts.icon !== undefined) parts.push(icon(opts.icon));
  parts.push(h("p", { class: "ui-empty__title" }, [opts.title]), h("p", { class: "ui-empty__text" }, [opts.text]));
  const actions = (opts.actions ?? []).slice(0, 2);
  if (actions.length > 0) parts.push(h("div", { class: "ui-empty__actions" }, actions));
  return h("div", { ...(opts.attrs ?? {}), class: "ui-empty", "data-empty-state": "" }, parts);
}

/** `emptyState` as the one item of a list, in place of its items. */
export function emptyItem(opts: EmptyStateOptions): HTMLElement {
  return h("li", { class: "ui-empty-item" }, [emptyState(opts)]);
}

/** `emptyState` as the one row of a table body, spanning its `columns` (at least one). */
export function emptyRow(columns: number, opts: EmptyStateOptions): HTMLElement {
  const span = String(Number.isFinite(columns) ? Math.max(1, Math.trunc(columns)) : 1);
  return h("tr", { class: "ui-empty-row" }, [h("td", { colspan: span }, [emptyState(opts)])]);
}

/** What `countBadge` shows. */
export interface CountBadgeProps extends Hooks {
  readonly count: number;
  /** The count in words for assistive technology, such as "1 unread". */
  readonly label: Text;
}

/**
 * A small count beside a heading, centred on its text. It shows the
 * number with no glyph, and its words to assistive technology. It is
 * hidden at zero, where the list's own words already say it is empty.
 */
export function countBadge(p: CountBadgeProps): HTMLElement {
  const n = Number.isFinite(p.count) ? Math.max(0, Math.trunc(p.count)) : 0;
  return h("span", { ...hookAttrs(p), class: "ui-count", hidden: n === 0 }, [
    h("span", { "aria-hidden": "true" }, [String(n)]),
    h("span", { class: "sr-only" }, [p.label]),
  ]);
}
