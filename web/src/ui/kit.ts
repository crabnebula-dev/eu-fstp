// The shared components of the `/app/` pages (ADR-014: in-house, no
// framework). Each one is a function over `core/dom.ts` `h`, so it keeps
// the tag and attribute allowlists and puts text in through
// `textContent` only. `site/ui.css` styles them under the `ui-` prefix.
//
// The rules of `site/ui.css` hold here too: a state is never shown by
// colour alone, so a badge, a callout and a step always carry their
// text, and focus is always visible.
//
// A component takes its words from the caller. It holds no catalogue,
// so every feature keeps its own labels and terminology overrides.

import { type Child, h, safeUrl } from "../core/dom.js";

/** The tone of a badge, a callout or a step mark. */
export type Tone = "success" | "warning" | "error" | "info" | "neutral";

/** The look of a button or a button-styled link. */
export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

/** The classes of a button or a link styled as one. */
export function buttonClass(variant: ButtonVariant): string {
  return `ui-button ui-button--${variant}`;
}

/** A `button` with `text`. Its `type` is `button` unless `attrs` says otherwise. */
export function button(
  text: string,
  variant: ButtonVariant,
  attrs: Readonly<Record<string, string | boolean>> = {},
): HTMLElement {
  return h("button", { type: "button", ...attrs, class: buttonClass(variant) }, [text]);
}

/**
 * A same-origin link styled as a button, or a plain `span` when `href`
 * is not a safe URL, so a bad path never becomes a link.
 */
export function linkButton(
  href: string,
  text: string,
  variant: ButtonVariant,
  attrs: Readonly<Record<string, string>> = {},
): HTMLElement {
  const safe = safeUrl(href);
  return safe === null
    ? h("span", { ...attrs, class: buttonClass(variant) }, [text])
    : h("a", { ...attrs, href: safe, class: buttonClass(variant) }, [text]);
}

/** A small label that names a state in words, toned by `tone`. */
export function badge(text: string, tone: Tone, attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  return h("span", { ...attrs, class: `ui-badge ui-badge--${tone}` }, [text]);
}

/** A boxed message. Its role, if any, comes from `attrs`. */
export function callout(tone: Tone, children: readonly Child[], attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  return h("div", { ...attrs, class: `ui-callout ui-callout--${tone}` }, children);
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

/**
 * A progress bar with its words: a native `progress` labelled by the
 * text beside it, so the count is read out and shown, not drawn alone.
 */
export function progressBar(done: number, total: number, text: string, id: string): HTMLElement {
  const max = Math.max(1, Math.trunc(total));
  const value = Math.min(max, Math.max(0, Math.trunc(done)));
  const labelId = `${id}-label`;
  return h("div", { class: "ui-progress", id }, [
    h("p", { id: labelId, class: "ui-progress__label" }, [text]),
    h("progress", { value: String(value), max: String(max), "aria-labelledby": labelId }),
  ]);
}

/**
 * Grey placeholder lines while a section loads. It is hidden from
 * assistive technology: the section that holds it says it is busy.
 */
export function skeleton(lines = 3): HTMLElement {
  const n = Math.min(12, Math.max(1, Math.trunc(lines)));
  return h(
    "div",
    { class: "ui-skeleton", "aria-hidden": "true" },
    Array.from({ length: n }, () => h("span", { class: "ui-skeleton__line" })),
  );
}

/**
 * A part of a page that is still loading: placeholder lines on screen,
 * and `text` for assistive technology, which also hears that the part
 * is busy. The caller replaces or removes it once the read answers.
 */
export function loading(text: string, lines = 3, attrs: Readonly<Record<string, string>> = {}): HTMLElement {
  return h("div", { ...attrs, class: ["ui-loading", attrs["class"] ?? ""].join(" ").trim(), "aria-busy": "true" }, [
    h("span", { class: "sr-only" }, [text]),
    skeleton(lines),
  ]);
}

/** The state of one step of a stepper. */
export type StepState = "done" | "attention" | "todo" | "locked";

/** One step of `stepper`. */
export interface StepperItem {
  /** The value of `data-step`. */
  readonly key: string;
  readonly name: string;
  /** The status in words, always shown. */
  readonly status: string;
  readonly state: StepState;
  /** The step's page, or null when it cannot be opened. */
  readonly href: string | null;
  readonly current: boolean;
  /** More attributes for the `li`, such as `data-status`. */
  readonly attrs?: Readonly<Record<string, string>>;
}

/** The tone of a step's mark and status badge. */
export function stepTone(s: StepState): Tone {
  switch (s) {
    case "done":
      return "success";
    case "attention":
      return "warning";
    case "todo":
      return "info";
    case "locked":
      return "neutral";
    default: {
      const never: never = s;
      throw new Error(`unknown step state ${String(never)}`);
    }
  }
}

/**
 * A vertical list of numbered steps in a `nav`. Each step shows its
 * number, its name and its status in words. A step that can be opened is
 * a link, and the current one carries `aria-current="page"`. `extra`
 * items, such as a summary link, follow the steps.
 */
export function stepper(
  items: readonly StepperItem[],
  opts: { readonly id: string; readonly label: string; readonly extra?: readonly HTMLElement[] },
): HTMLElement {
  const lis = items.map((it, i) => {
    const content: Child[] = [
      h("span", { class: `ui-step__mark ui-step__mark--${stepTone(it.state)}`, "aria-hidden": "true" }, [
        it.state === "done" ? "✓" : String(i + 1),
      ]),
      h("span", { class: "ui-step__text" }, [
        h("span", { class: "ui-step__name" }, [it.name]),
        // The name reads "Name: status" to assistive technology.
        h("span", { class: "fstp-visually-hidden" }, [": "]),
        h("span", { class: "ui-step__status" }, [it.status]),
      ]),
    ];
    const safe = it.href === null ? null : safeUrl(it.href);
    const inner =
      safe === null
        ? h("span", { class: "ui-step__body" }, content)
        : h("a", it.current ? { class: "ui-step__body", href: safe, "aria-current": "page" } : { class: "ui-step__body", href: safe }, content);
    const cls = `ui-step ui-step--${it.state}${it.current ? " ui-step--current" : ""}`;
    return h("li", { ...(it.attrs ?? {}), "data-step": it.key, class: cls }, [inner]);
  });
  return h("nav", { id: opts.id, class: "ui-stepper", "aria-label": opts.label }, [
    h("ol", {}, [...lis, ...(opts.extra ?? [])]),
  ]);
}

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
