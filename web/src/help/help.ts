// The "i" control of field help (SA-13, R-NF-03). One shared in-house
// component that every field editor in SA-13's scope uses.
//
// - The control is a real `<button type="button">` beside the field's
//   label, named "About <field label>". Its glyph comes from the style
//   sheet (`site/ui.css` `.fstp-info`), so no text node competes with
//   the name and no inline style is needed (CSP).
// - It follows the disclosure pattern: `aria-expanded` and
//   `aria-controls` point to the help region, which is hidden by default
//   and sits under the label, never as a tooltip. A click toggles it. A
//   native button turns Enter and Space into that click.
// - `attachHelp` puts the button inside the label or legend, in one
//   no-wrap span with the last word, so it never sits alone on a line
//   when the text wraps. The control or the group is then named through
//   `aria-labelledby` by the spans of the text alone, so the button's
//   name never joins its name.
//
// The texts come from `help/messages.en.ts`. A missing text adds no
// control, so a page never breaks on it; the SA-13 completeness tests
// keep every text present.

import { h } from "../core/dom.js";
import { createI18n, type I18n, type Label } from "../core/i18n.js";
import { fieldHelp, type Help } from "../ui/help.js";
export { helpToggle, type Help } from "../ui/help.js";
import { HELP_CATALOGUE } from "./messages.en.js";

/** The help catalogue. */
const ht: I18n = createI18n({ catalogues: [HELP_CATALOGUE], locale: HELP_CATALOGUE.locale });

/** The help text `id`, or null when the catalogue has none. */
export function helpText(id: string): Label | null {
  return Object.prototype.hasOwnProperty.call(HELP_CATALOGUE.labels, id) ? ht.label(id) : null;
}

/** The help id of creator field `key`, such as `help.field.identity.name`. */
export function fieldHelpId(key: string): string {
  return `help.field.${key}`;
}

/**
 * A label for control `id`, followed by its "i" button and help region,
 * for a page to place where the bare label went. Without a help text it
 * is the label alone.
 */
export function labelWithHelp(id: string, label: string, helpId: string): HTMLElement[] {
  const l = h("label", { for: id }, [label]);
  const text = helpText(helpId);
  if (text === null) return [l];
  const help = fieldHelp(id, label, text, helpId);
  return [l, help.button, help.region];
}

/**
 * The label of `control`, named `label`, with the "i" button of help
 * text `helpId` after its last word, then the help region. The control
 * is named by the label text alone. Without a text, the label alone.
 */
export function labelWithInlineHelp(control: HTMLElement, label: string, helpId: string): HTMLElement[] {
  const id = control.getAttribute("id") ?? "";
  const l = h("label", { for: id }, [label]);
  const text = helpText(helpId);
  if (text === null) return [l];
  const help = fieldHelp(id, label, text, helpId);
  control.setAttribute("aria-labelledby", textThenButton(l, id, help.button));
  return [l, help.region];
}

/** Inserts `nodes` into `parent` after its child `ref`. */
function insertAfter(parent: Node, ref: Node, nodes: readonly Node[]): void {
  const kids: Node[] = Array.from(parent.childNodes);
  const next = kids[kids.indexOf(ref) + 1] ?? null;
  for (const n of nodes) parent.insertBefore(n, next);
}

/** The element below `root` whose id is `id`, or null. */
function byId(root: Element, id: string): Element | null {
  for (const c of Array.from(root.children)) {
    if (c.getAttribute("id") === id) return c;
    const deeper = byId(c, id);
    if (deeper !== null) return deeper;
  }
  return null;
}

/**
 * Rebuilds `el` as its text with `button` after the last word, both in a
 * no-wrap span, and returns the ids of the spans that hold the text
 * alone, for `aria-labelledby`.
 */
function textThenButton(el: HTMLElement, base: string, button: HTMLElement): string {
  const text = (el.textContent ?? "").replace(/\s+/g, " ").trim();
  const cut = text.lastIndexOf(" ");
  const head = cut < 0 ? "" : text.slice(0, cut + 1);
  const last = cut < 0 ? text : text.slice(cut + 1);
  const headId = `${base}-name`;
  const lastId = `${base}-name-end`;
  el.replaceChildren(
    ...(head === "" ? [] : [h("span", { id: headId }, [head])]),
    h("span", { class: "fstp-label-end" }, [h("span", { id: lastId }, [last]), button]),
  );
  return head === "" ? lastId : `${headId} ${lastId}`;
}

/**
 * Puts help text `helpId` on `label`, a `label` or `legend` already in
 * its parent. The button goes inside it, after the last word, and the
 * region follows it. The labelled control, or the legend's group, is
 * named by the text alone. `base` is an identifier unique on the page.
 * Returns null, and changes nothing, without a text or a parent.
 */
export function attachHelp(label: HTMLElement, base: string, helpId: string): Help | null {
  const text = helpText(helpId);
  const parent = label.parentElement;
  if (text === null || parent === null) return null;
  const help = fieldHelp(base, (label.textContent ?? "").replace(/\s+/g, " ").trim(), text, helpId);
  const names = textThenButton(label, base, help.button);
  if (label.localName === "legend") {
    parent.setAttribute("aria-labelledby", names);
  } else {
    const target = label.getAttribute("for");
    const control = target === null ? null : byId(parent, target);
    control?.setAttribute("aria-labelledby", names);
  }
  insertAfter(parent, label, [help.region]);
  return help;
}
