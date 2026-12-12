// The shared components of the `/app/` pages (ADR-014: in-house, no
// framework). Each one is a function over `core/dom.ts` `h`, so it keeps
// the tag and attribute allowlists and puts text in through
// `textContent` only. `site/ui.css` styles them under the `ui-` prefix.
//
// The typed components live in `button.ts`, `feedback.ts`, `form.ts`,
// `layout.ts` and `list.ts`. This module holds the progress, loading
// and stepper parts.
//
// The rules of `site/ui.css` hold here too: a state is never shown by
// colour alone, so a step always carries its text, and focus is always
// visible.
//
// A component takes its words from the caller. It holds no catalogue,
// so every feature keeps its own labels and terminology overrides.

import { type Child, h, safeUrl } from "../core/dom.js";
import type { Tone } from "./types.js";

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
  /** The status in words, included in the accessible name. */
  readonly status: string;
  readonly state: StepState;
  /** The step's page, or null when it cannot be opened. */
  readonly href: string | null;
  readonly current: boolean;
  /** The number in the mark, when it is not the step's place in the list. */
  readonly number?: number;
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

/** A heading of `stepper` over some of its steps. */
export interface StepperGroup {
  readonly title: string;
  readonly keys: readonly string[];
  /** More attributes for the group's `li`, such as `data-group`. */
  readonly attrs?: Readonly<Record<string, string>>;
}

/** How `stepper` lays its steps out. */
export interface StepperOptions {
  readonly id: string;
  /** The `nav`'s accessible name. */
  readonly label: string;
  /** A note after the steps, such as why the later ones are locked. */
  readonly note?: Child;
  /**
   * `list` (the default) stacks the steps with their status below each
   * name. `bar` puts them on one line with the status for assistive
   * technology only, and needs `compact`: below 1024 px the line gives
   * way to a progress bar with that text, such as "Stage 3 of 7".
   */
  readonly layout?: "list" | "bar";
  readonly compact?: { readonly done: number; readonly total: number; readonly text: string };
  /**
   * Steps under headings: each group is an item with its `h2` and the
   * steps whose keys it lists, in the order of `items`.
   */
  readonly groups?: readonly StepperGroup[];
}

/**
 * Numbered steps in a `nav`. Each step shows its number, its name and its
 * status in words. A step that can be opened is a link, and the current
 * one carries `aria-current="page"`. A `note`, such as why the later
 * steps are locked, follows them.
 */
export function stepper(items: readonly StepperItem[], opts: StepperOptions): HTMLElement {
  const lis = items.map((it, i) => {
    const content: Child[] = [
      h("span", { class: `ui-step__mark ui-step__mark--${stepTone(it.state)}`, "aria-hidden": "true" }, [
        it.state === "done" ? "✓" : String(it.number ?? i + 1),
      ]),
      h("span", { class: "ui-step__text" }, [
        h("span", { class: "ui-step__name" }, [it.name]),
        // The name reads "Name: status" to assistive technology.
        h("span", { class: "fstp-visually-hidden" }, [": "]),
        h("span", { class: it.state === "locked" && !it.current ? "sr-only" : "ui-step__status" }, [it.status]),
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
  const bar = opts.layout === "bar";
  const compact = bar && opts.compact !== undefined
    ? [h("div", { class: "ui-stepper__compact" }, [progressBar(opts.compact.done, opts.compact.total, opts.compact.text, `${opts.id}-compact`)])]
    : [];
  return h("nav", { id: opts.id, class: bar ? "ui-stepper ui-stepper--bar" : "ui-stepper", "aria-label": opts.label }, [
    h("ol", {}, [...grouped(items, lis, opts.groups), ...(opts.note === undefined ? [] : [h("li", { class: "ui-stepper__note" }, [opts.note])])]),
    ...compact,
  ]);
}

/** The step items as they are, or under their group headings. */
function grouped(items: readonly StepperItem[], lis: readonly HTMLElement[], groups: readonly StepperGroup[] | undefined): HTMLElement[] {
  if (groups === undefined) return [...lis];
  return groups.map((g) =>
    h("li", { ...(g.attrs ?? {}), class: "ui-stepper__group" }, [
      h("h2", {}, [g.title]),
      h("ol", {}, lis.filter((_, i) => g.keys.includes(items[i]?.key ?? ""))),
    ]),
  );
}
