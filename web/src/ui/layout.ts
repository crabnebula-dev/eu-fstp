// The frame of a page, cards and titled sections (ADR-014, R-NF-03).
//
// A page has one `main` landmark labelled by its one `h1`, and one alert
// region for refusals right under the heading. The shell around `main`
// (navigation, footer) belongs to the caller, so the kit depends on no
// feature.

import { type Child, h } from "../core/dom.js";
import { type AlertRegion, alertRegion } from "./feedback.js";
import { type Hooks, type Text, hookAttrs } from "./types.js";

/** What `page` builds. */
export interface PageProps {
  /** The words of the `h1`. */
  readonly title: Text;
  /** The document title, often the page title and the site name. */
  readonly documentTitle: string;
  /** The document language. */
  readonly lang: string;
  /** Elements between the heading and the alert region, such as a state line. */
  readonly head?: readonly HTMLElement[];
  /** Elements after the alert region: the page content, or slots for it. */
  readonly body?: readonly HTMLElement[];
}

/** The parts of a page its code fills. */
export interface PageHandle {
  /** The one `main` landmark, `#main`. */
  readonly main: HTMLElement;
  /** The `h1`, `#page-title`. */
  readonly heading: HTMLElement;
  /** The alert region, `#page-alert`. */
  readonly alert: AlertRegion;
  /** Replaces the words of the `h1` and the document title. */
  retitle(title: Text, documentTitle: string): void;
  /** Moves focus to the `h1`, for a page that replaced the element that held it (WCAG 2.2 SC 2.4.3). */
  focusTitle(): void;
}

/**
 * Starts a page: sets the document language and title, and builds
 * `main` with its `h1`, the alert region and the given parts. The
 * heading takes focus from script only, never from the Tab key.
 */
export function page(p: PageProps): PageHandle {
  document.documentElement.lang = p.lang;
  document.title = p.documentTitle;
  const heading = h("h1", { id: "page-title", tabindex: "-1" }, [p.title]);
  const alert = alertRegion({ id: "page-alert" });
  const main = h("main", { id: "main", "aria-labelledby": "page-title" }, [
    heading,
    ...(p.head ?? []),
    alert.root,
    ...(p.body ?? []),
  ]);
  return {
    main,
    heading,
    alert,
    retitle(title, documentTitle) {
      heading.replaceChildren(title);
      document.title = documentTitle;
    },
    focusTitle() {
      heading.focus();
    },
  };
}

/** What `card` builds. */
export interface CardOptions {
  readonly id?: string;
  /** More classes after `ui-card`, such as a feature hook. */
  readonly extraClass?: string;
  /** The heading. With it, the section is labelled by the heading. */
  readonly title?: string;
  /** The heading's id. Defaults to `<id>-title` when `id` is given. */
  readonly titleId?: string;
  /** The heading level. Defaults to `h2`. */
  readonly level?: "h2" | "h3";
  /** One line under the heading. */
  readonly description?: string;
  /** Elements beside the heading, such as a badge. */
  readonly aside?: readonly Child[];
  readonly body: readonly Child[];
  /** The action row at the bottom of the card. */
  readonly footer?: readonly Child[];
}

/** A `section` with a border, a heading, its body and an optional action row. */
export function card(opts: CardOptions): HTMLElement {
  const attrs: Record<string, string> = { class: opts.extraClass === undefined ? "ui-card" : `ui-card ${opts.extraClass}` };
  if (opts.id !== undefined) attrs["id"] = opts.id;
  const head: HTMLElement[] = [];
  if (opts.title !== undefined) {
    const titleId = opts.titleId ?? (opts.id === undefined ? undefined : `${opts.id}-title`);
    const hAttrs: Record<string, string> = { class: "ui-card__title" };
    if (titleId !== undefined) {
      hAttrs["id"] = titleId;
      attrs["aria-labelledby"] = titleId;
    }
    const top: Child[] = [h(opts.level ?? "h2", hAttrs, [opts.title])];
    if (opts.aside !== undefined && opts.aside.length > 0) {
      top.push(h("div", { class: "ui-card__aside" }, opts.aside));
    }
    head.push(h("div", { class: "ui-card__head" }, top));
    if (opts.description !== undefined) {
      head.push(h("p", { class: "ui-card__description" }, [opts.description]));
    }
  }
  const parts: HTMLElement[] = [...head, h("div", { class: "ui-card__body" }, opts.body)];
  if (opts.footer !== undefined && opts.footer.length > 0) {
    parts.push(h("div", { class: "ui-card__footer" }, opts.footer));
  }
  return h("section", attrs, parts);
}

/** What `section` builds. */
export interface SectionProps extends Hooks {
  /** The heading. A server value, such as a proposal title, is shown as text only. */
  readonly title: string;
  /** The heading's id. Defaults to `<id>-heading` when `id` is given. */
  readonly titleId?: string;
  /** The heading level. Defaults to 2. */
  readonly level?: 2 | 3 | 4;
  readonly body: readonly Child[];
}

/** A `section` without a border, labelled by its heading, with its body after it. */
export function section(p: SectionProps): HTMLElement {
  const titleId = p.titleId ?? (p.id === undefined ? undefined : `${p.id}-heading`);
  const attrs: Record<string, string> = { ...hookAttrs(p), class: "ui-section" };
  const hAttrs: Record<string, string> = {};
  if (titleId !== undefined) {
    attrs["aria-labelledby"] = titleId;
    hAttrs["id"] = titleId;
  }
  return h("section", attrs, [h(`h${String(p.level ?? 2)}`, hAttrs, [p.title]), ...p.body]);
}
