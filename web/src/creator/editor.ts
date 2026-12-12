// Value editors of the creator step pages and the import review (R-PG-01,
// R-NF-03; M4 design section 3.9).
//
// Each field is built from its shape in `fields.ts`. Every leaf of the
// value has one labelled control whose `data-path` is the leaf's JSON
// pointer (RFC 6901) within the field value; a scalar field's control has
// `data-path=""`. This is the field value contract of
// `e2e/creator/support.ts` `setFieldValue`, an interim reading pending
// Daniel. Its rules:
//
// - A `select` holds an option value, and a checkbox a boolean.
// - Any other control holds the leaf's text: a string as it is, an
//   integer in decimal digits, an ADR-006 amount as its string (shown
//   with its whole euros grouped, which the editor reads back), a date
//   as `YYYY-MM-DD` in a date control. An empty control is `null`.
// - A list is `[data-path][data-kind="list"]` with items
//   `[data-item="<ptr>/<i>"]` numbered from 0 and renumbered on removal,
//   and the buttons `[data-action="add"][data-for="<ptr>"]` and
//   `[data-action="remove"][data-for="<ptr>/<i>"]`.
// - A closed set of tokens is `[data-path][data-kind="set"]` holding one
//   checkbox per token, whose `value` is the token.
// - A numbered `id` member of a list item has no control.
// - A list item is one row. Its number is in its labels for assistive
//   technology only, and its remove button is an icon button named
//   "Remove item <n> of <field>".
//
// The editor never rewrites what a person typed. It reads values only on
// save, and the server decides what is valid.

import { clearError, linkError } from "../core/a11y.js";
import { type Child, h } from "../core/dom.js";
import { buttonClass, iconButton } from "../ui/button.js";
import { dateInput, dayRead, inputEl, moneyInput, selectField } from "../ui/form.js";
import { nameWords } from "../ui/format.js";
import type { Label } from "../core/i18n.js";
import { attachHelp, fieldHelpId } from "../help/help.js";
import type { FieldDef, Member, Shape } from "./fields.js";
import { labelOr, t } from "./i18n.js";
import { canonicalJson, record } from "./model.js";
import { closedChoice, percentOk, delayChoice, delayValue, MAX_DELAY_DAYS, OTHER, usualChoice, usualValue } from "./usual.js";

/** A value a person entered that the page cannot send, tied to its control. */
export interface Problem {
  readonly control: HTMLElement;
  readonly message: Label;
}

/** The outcome of reading an editor. */
export type Read = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly problems: readonly Problem[] };

/** One built value editor. */
interface Node {
  readonly el: HTMLElement;
  read(): Read;
}

/** What every control of one editor shares. */
interface Ctx {
  /** The id prefix, an identifier. */
  readonly prefix: string;
  /** Marks the editor touched after an add or a removal. */
  readonly touch: () => void;
}

/**
 * The label of a control. `suffix`, such as ", item 2", is read by
 * assistive technology only. With `hidden` the whole label is, as for
 * the one control of a list item, whose row the list already shows.
 */
interface Lbl {
  readonly text: Label;
  readonly suffix: string | null;
  readonly hidden: boolean;
}

/** A label with nothing hidden. */
function plain(text: Label): Lbl {
  return { text, suffix: null, hidden: false };
}

/** The children of a `label` or `legend` for `l`. */
function labelKids(l: Lbl): Child[] {
  return l.suffix === null ? [l.text] : [l.text, h("span", { class: "fstp-visually-hidden" }, [l.suffix])];
}

/** The attributes of a `label` or `legend` for `l`. */
function labelAttrs(l: Lbl, attrs: Readonly<Record<string, string>> = {}): Record<string, string> {
  return l.hidden ? { ...attrs, class: "fstp-visually-hidden" } : { ...attrs };
}

/** The whole text of `l`, as assistive technology reads it. */
function spoken(l: Lbl): string {
  return l.suffix === null ? l.text : `${l.text}${l.suffix}`;
}

/** The control id of the leaf at `ptr`. */
function idOf(ctx: Ctx, ptr: string): string {
  return ptr === "" ? ctx.prefix : `${ctx.prefix}${ptr.split("/").join(".")}`;
}

/** The label of a member, from the catalogue. */
export function memberLabel(name: string): Label {
  return labelOr(`creator.member.${name}`, () => t.label("creator.member.unnamed", { name }));
}

/** The label of an option token, from the catalogue. */
export function optionLabel(token: string): Label {
  return labelOr(`creator.option.${token}`, () => t.label("creator.option.unnamed", { token }));
}

/** The label of a field, from the catalogue. */
export function fieldLabel(key: string): Label {
  return labelOr(`creator.field.${key}`, () => t.label("creator.field.unnamed", { key }));
}

/** The hint of a leaf kind, or null. */
function hintOf(shape: Shape): Label | null {
  switch (shape.t) {
    case "percent":
      return t.label("creator.hint.percent");
    default:
      return null;
  }
}

const INTEGER = /^-?(0|[1-9][0-9]{0,15})$/;

function ok(value: unknown): Read {
  return { ok: true, value };
}

function bad(control: HTMLElement, message: Label): Read {
  return { ok: false, problems: [{ control, message }] };
}

/** Joins member reads, collecting every problem. */
function all(reads: readonly Read[]): { readonly values: unknown[]; readonly problems: Problem[] } {
  const values: unknown[] = [];
  const problems: Problem[] = [];
  for (const r of reads) {
    if (r.ok) {
      values.push(r.value);
    } else {
      problems.push(...r.problems);
    }
  }
  return { values, problems };
}

/**
 * A euro amount (ADR-006) in the kit money input: a "€" before it and
 * grouped digits. A stored text that is not an amount shows as it is.
 */
function amountLeaf(value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  const id = idOf(ctx, ptr);
  const money = moneyInput({ id, "data-path": ptr }, typeof value === "string" ? value : "");
  const el = h("div", { class: "fstp-control" }, [h("label", labelAttrs(label, { for: id }), labelKids(label)), money.root]);
  return {
    el,
    read(): Read {
      const r = money.read();
      if (r.kind === "empty") return ok(null);
      return r.kind === "value" ? ok(r.value) : bad(money.control, t.label("creator.problem.amount"));
    },
  };
}

/**
 * A day in the browser's date input, held as `YYYY-MM-DD`. A stored
 * value that is not a day falls back to a text control, so it is kept.
 */
function dateLeaf(value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node | null {
  if (value !== null && value !== undefined && !(typeof value === "string" && dayRead(value).kind === "value")) return null;
  const id = idOf(ctx, ptr);
  const day = dateInput({ id, "data-path": ptr }, typeof value === "string" ? value : "");
  const el = h("div", { class: "fstp-control" }, [h("label", labelAttrs(label, { for: id }), labelKids(label)), day.root]);
  return {
    el,
    read(): Read {
      const r = day.read();
      if (r.kind === "empty") return ok(null);
      return r.kind === "value" ? ok(r.value) : bad(day.control, t.label("creator.problem.date"));
    },
  };
}

/** A text-like leaf: text, amount, integer, percentage or date. */
function leaf(shape: Shape, value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  if (shape.t === "amount") return amountLeaf(value, ptr, label, ctx);
  if (shape.t === "date") {
    const day = dateLeaf(value, ptr, label, ctx);
    if (day !== null) return day;
  }
  const id = idOf(ctx, ptr);
  const attrs: Record<string, string | boolean> = { id, "data-path": ptr };
  const hint = hintOf(shape);
  const hintId = `${id}.hint`;
  if (hint !== null) {
    attrs["aria-describedby"] = hintId;
  }
  if (shape.t === "int" || shape.t === "percent") {
    attrs["inputmode"] = shape.t === "int" ? "numeric" : "decimal";
    attrs["autocomplete"] = "off";
    attrs["spellcheck"] = "false";
  }
  const long = shape.t === "text" && shape.long;
  // A value this editor cannot show as text, such as a stored narrative
  // reference, is shown read-only and kept as it is.
  const shown = value === null || value === undefined ? "" : typeof value === "string" ? value : typeof value === "number" ? String(value) : null;
  if (shown === null) {
    attrs["readonly"] = true;
  }
  const control = long ? h("textarea", { ...attrs, rows: "4" }) : h("input", { ...attrs, type: "text" });
  if (control instanceof HTMLTextAreaElement || control instanceof HTMLInputElement) {
    control.value = shown ?? (canonicalJson(value) ?? "");
  }
  const children: HTMLElement[] = [h("label", labelAttrs(label, { for: id }), labelKids(label)), control];
  if (hint !== null) {
    children.push(h("p", { id: hintId, class: "fstp-hint" }, [hint]));
  }
  const el = h("div", { class: "fstp-control" }, children);
  if (shape.t === "percent") addUnit(el, "creator.unit.percent");
  return {
    el,
    read(): Read {
      if (shown === null) {
        return ok(value);
      }
      const text = control instanceof HTMLTextAreaElement || control instanceof HTMLInputElement ? control.value : "";
      if (text === "") {
        return ok(null);
      }
      if (shape.t === "int") {
        const n = Number(text);
        return INTEGER.test(text) && Number.isSafeInteger(n) ? ok(n) : bad(control, t.label("creator.problem.int"));
      }
      if (shape.t === "percent") {
        return percentOk(text) ? ok(text) : bad(control, t.label("creator.problem.percent"));
      }
      return ok(text);
    },
  };
}

function checkbox(value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  const id = idOf(ctx, ptr);
  const box = h("input", { id, type: "checkbox", "data-path": ptr, checked: value === true });
  const el = h("div", { class: "fstp-check" }, [box, h("label", { for: id }, labelKids(label))]);
  return {
    el,
    read(): Read {
      return ok(box instanceof HTMLInputElement ? box.checked : false);
    },
  };
}

function choice(options: readonly string[], value: unknown, ptr: string, label: Lbl, ctx: Ctx, extra?: () => void): Node {
  const id = idOf(ctx, ptr);
  const opts = [h("option", { value: "" }, [t.label("creator.value.unset")])];
  for (const o of options) {
    opts.push(h("option", { value: o, selected: value === o }, [optionLabel(o)]));
  }
  // A value outside the closed list stays visible as "Other: <value>",
  // so it is never lost; it cannot be typed.
  const { kept } = closedChoice(options, value);
  if (kept !== null) {
    opts.push(h("option", { value: kept, selected: true }, [t.label("creator.usual.kept", { value: kept })]));
  }
  const field = selectField({ id, data: { "data-path": ptr }, label: label.text, options: opts });
  fixLabel(field.root, label);
  if (extra !== undefined) {
    field.control.addEventListener("change", extra);
  }
  return {
    el: field.root,
    read(): Read {
      const v = field.control.value;
      return ok(v === "" ? null : v);
    },
  };
}

/**
 * An open token with usual values: a select of them and "Other". "Other"
 * shows a text field; a stored value outside the options selects "Other"
 * with the value filled in, so it is never lost.
 */
function usualOf(options: readonly string[], preset: string | null, value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  const id = idOf(ctx, ptr);
  const start = usualChoice(options, value, preset);
  const opts = [
    h("option", { value: "" }, [t.label("creator.value.unset")]),
    ...options.map((o) => h("option", { value: o, selected: start.choice === o }, [optionLabel(o)])),
    h("option", { value: OTHER, selected: start.choice === OTHER }, [t.label("creator.usual.other")]),
  ];
  const field = selectField({ id, data: { "data-path": ptr, "data-other": "" }, label: label.text, options: opts });
  fixLabel(field.root, label);
  const select = field.control;
  const otherId = `${id}.other`;
  const hintId = `${otherId}.hint`;
  // The "Other" text field has its hint after it, which the kit field does not take.
  const other = inputEl({ id: otherId, type: "text", "data-other-for": ptr, autocomplete: "off", spellcheck: "false", "aria-describedby": hintId });
  other.value = start.other;
  const otherBox = h("div", { class: "fstp-other", hidden: start.choice !== OTHER }, [
    h("label", { for: otherId }, [t.label("creator.usual.other_value")]),
    other,
    h("p", { id: hintId, class: "fstp-hint" }, [t.label("creator.usual.other_hint")]),
  ]);
  select.addEventListener("change", () => {
    const chosen = select.value === OTHER;
    otherBox.toggleAttribute("hidden", !chosen);
    if (chosen) other.focus();
  });
  field.root.append(otherBox);
  return {
    el: field.root,
    read(): Read {
      const v = usualValue(options, select.value, other.value);
      if (select.value === OTHER && v === null) return bad(other, t.label("creator.problem.other"));
      return ok(v);
    },
  };
}

/**
 * A delay: "Immediately" or "After [n] days", as radios. The number field
 * shows only for the second. A stored token of neither form is kept as a
 * third, read-only choice.
 */
function delayOf(now: string, value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  const id = idOf(ctx, ptr);
  const start = delayChoice(now, value);
  const radio = (choice: string, checked: boolean): HTMLElement =>
    h("input", { id: `${id}.${choice}`, type: "radio", name: id, value: choice, checked });
  const nowBox = radio("now", start.kind === "now");
  const afterBox = radio("after", start.kind === "after");
  const daysId = `${id}.days`;
  const days = h("input", { id: daysId, type: "text", inputmode: "numeric", autocomplete: "off", "aria-label": t.label("creator.delay.days_label") });
  if (days instanceof HTMLInputElement && start.kind === "after") days.value = String(start.days);
  const daysBox = h("span", { class: "fstp-delay-days", hidden: start.kind !== "after" }, [days, h("span", { class: "fstp-unit" }, [t.label("creator.unit.days")])]);
  const kept = start.kind === "other" ? start.token : "";
  const rows: HTMLElement[] = [
    h("div", { class: "fstp-check" }, [nowBox, h("label", { for: `${id}.now` }, [t.label("creator.delay.now")])]),
    h("div", { class: "fstp-delay-after" }, [afterBox, h("label", { for: `${id}.after` }, [t.label("creator.delay.after")]), daysBox]),
  ];
  const otherBox = kept === "" ? null : radio("other", true);
  if (otherBox !== null) {
    rows.push(h("div", { class: "fstp-check" }, [otherBox, h("label", { for: `${id}.other` }, [t.label("creator.usual.kept", { value: kept })])]));
  }
  const boxes = [nowBox, afterBox, ...(otherBox === null ? [] : [otherBox])];
  const el = h("fieldset", { "data-path": ptr, "data-kind": "delay", class: "fstp-group" }, [h("legend", labelAttrs(label), labelKids(label)), ...rows]);
  const sync = (): void => {
    const after = afterBox instanceof HTMLInputElement && afterBox.checked;
    daysBox.toggleAttribute("hidden", !after);
    if (after) days.focus();
  };
  for (const b of boxes) b.addEventListener("change", sync);
  return {
    el,
    read(): Read {
      const chosen = boxes.find((b) => b instanceof HTMLInputElement && b.checked);
      const choice = chosen instanceof HTMLInputElement ? chosen.value : start.kind === "unset" ? "" : start.kind;
      const text = days instanceof HTMLInputElement ? days.value : start.kind === "after" ? String(start.days) : "";
      const v = delayValue(now, choice, text, kept);
      if (v === "bad") return bad(days, t.label("creator.problem.days", { max: String(MAX_DELAY_DAYS) }));
      return ok(v);
    },
  };
}

/**
 * The one value the platform carries out, as a sentence. A stored value
 * that differs is shown read-only and marked as not in force; it is kept.
 */
function fixedOf(fixed: string, fact: string, value: unknown, ptr: string, label: Lbl): Node {
  const held = typeof value === "string" && value !== "" ? value : null;
  const differs = held !== null && held !== fixed;
  const lines: HTMLElement[] = [h("p", { class: "fstp-fixed" }, [t.label(fact)])];
  if (differs) {
    lines.push(h("p", { class: "fstp-hint", "data-not-in-force": "" }, [t.label("creator.fixed.not_in_force", { value: held })]));
  }
  const el = h("div", { class: "fstp-control", "data-path": ptr, "data-kind": "fixed" }, [h("label", { class: "fstp-fixed-label" }, labelKids(label)), ...lines]);
  return { el, read: (): Read => ok(held ?? fixed) };
}

function tokenSet(options: readonly string[], value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  const chosen = new Set(Array.isArray(value) ? (value as unknown[]).filter((x): x is string => typeof x === "string") : []);
  const boxes: HTMLInputElement[] = [];
  const items: HTMLElement[] = [];
  const offered = [...options, ...[...chosen].filter((c) => !options.includes(c))];
  offered.forEach((o, i) => {
    const id = `${idOf(ctx, ptr)}.set${i}`;
    const box = h("input", { id, type: "checkbox", value: o, checked: chosen.has(o) });
    if (box instanceof HTMLInputElement) {
      boxes.push(box);
    }
    items.push(h("div", { class: "fstp-check" }, [box, h("label", { for: id }, [optionLabel(o)])]));
  });
  const el = h("fieldset", { "data-path": ptr, "data-kind": "set", class: "fstp-group" }, [h("legend", labelAttrs(label), labelKids(label)), ...items]);
  return {
    el,
    read(): Read {
      return ok(boxes.filter((b) => b.checked).map((b) => b.value));
    },
  };
}

/** The first form control inside `el`, or null. */
export function firstControl(el: HTMLElement): HTMLElement | null {
  for (const c of Array.from(el.querySelectorAll("*"))) {
    if (c instanceof HTMLInputElement || c instanceof HTMLSelectElement || c instanceof HTMLTextAreaElement) {
      return c;
    }
  }
  return null;
}

/** The largest decimal `id` among `items`, or 0. */
function largestId(ids: readonly string[]): number {
  let n = 0;
  for (const id of ids) {
    if (/^[1-9][0-9]{0,8}$/.test(id)) {
      n = Math.max(n, Number(id));
    }
  }
  return n;
}

/** Adds the hidden suffix of `l` to the label the kit field built in `root`, or hides the label. */
function fixLabel(root: HTMLElement, l: Lbl): void {
  const el = Array.from(root.children).find((c) => c.localName === "label");
  if (!(el instanceof HTMLElement)) return;
  if (l.suffix !== null) el.append(h("span", { class: "fstp-visually-hidden" }, [l.suffix]));
  if (l.hidden) el.classList.add("fstp-visually-hidden");
}

/** Whether an item of `shape` is one control, so its row needs no visible label. */
function oneControl(shape: Shape): boolean {
  if (shape.t === "object") return shape.members.filter((x) => !x.auto).length === 1;
  return shape.t !== "list" && shape.t !== "tagged" && shape.t !== "set" && shape.t !== "delay";
}

/**
 * A list, one compact row per item: the item's controls, then a remove
 * icon button. One "Add" link-styled button follows the list. Item
 * numbers are for assistive technology only.
 */
function listOf(item: Shape, value: unknown, ptr: string, label: Lbl, ctx: Ctx): Node {
  const values: unknown[] = Array.isArray(value) ? [...(value as unknown[])] : [];
  // The numbered ids of keyed items. A loaded item keeps its id.
  const ids: string[] = values.map((v, i) => {
    const id = record(v)?.["id"];
    return typeof id === "string" ? id : String(i + 1);
  });
  let nodes: Node[] = [];
  const name = spoken(label);
  const box = h("div", { class: "fstp-items" });
  const add = h("button", { type: "button", class: buttonClass("link", "small"), "data-action": "add", "data-for": ptr }, [
    t.label("creator.list.add_short"),
    h("span", { class: "fstp-visually-hidden" }, [t.label("creator.list.add_rest", { field: name })]),
  ]);
  const single = oneControl(item);
  const el = h("fieldset", { "data-path": ptr, "data-kind": "list", class: ["fstp-group", "fstp-list-field"].join(" ") }, [
    h("legend", labelAttrs(label), labelKids(label)),
    box,
    add,
  ]);

  /** The current values of the items, as their controls hold them. */
  const current = (): unknown[] => nodes.map((n, i) => {
    const r = n.read();
    return r.ok ? r.value : values[i];
  });

  const render = (): void => {
    nodes = values.map((v, i) => {
      const n = String(i + 1);
      const at = `${ptr}/${i}`;
      const itemLabel: Lbl = { text: label.text, suffix: t.label("creator.list.item_suffix", { n }), hidden: true };
      return build(item, v, at, itemLabel, ctx, n, ids[i] ?? n);
    });
    box.replaceChildren(
      ...nodes.map((node, i) => {
        const at = `${ptr}/${i}`;
        const remove = iconButton({
          icon: "remove",
          label: t.label("creator.list.remove", { field: name, n: String(i + 1) }),
          data: { "data-action": "remove", "data-for": at },
        });
        remove.addEventListener("click", () => {
          const kept = current();
          kept.splice(i, 1);
          ids.splice(i, 1);
          values.splice(0, values.length, ...kept);
          ctx.touch();
          render();
          add.focus();
        });
        return h("div", { "data-item": at, class: single ? ["fstp-item", "fstp-item--single"].join(" ") : "fstp-item" }, [node.el, remove]);
      }),
    );
  };

  add.addEventListener("click", () => {
    const kept = current();
    values.splice(0, values.length, ...kept, null);
    ids.push(String(largestId(ids) + 1));
    ctx.touch();
    render();
    const last = box.lastElementChild;
    const first = last instanceof HTMLElement ? firstControl(last) : null;
    first?.focus();
  });
  render();
  return {
    el,
    read(): Read {
      const { values: vs, problems } = all(nodes.map((n) => n.read()));
      return problems.length > 0 ? { ok: false, problems } : ok(vs);
    },
  };
}

/** The label of member `name`, in list item `item` when there is one. */
function memberLbl(name: string, item: string | null): Lbl {
  return { text: memberLabel(name), suffix: item === null ? null : t.label("creator.list.item_suffix", { n: item }), hidden: false };
}

function members(list: readonly Member[], value: unknown, ptr: string, ctx: Ctx, item: string | null, id: string | null): Node[] {
  const o = record(value);
  return list.map((x) => {
    if (x.auto) {
      const fixed = id;
      return {
        el: h("span", { hidden: true }),
        read: (): Read => ok(fixed),
      };
    }
    return build(x.shape, o === null ? null : (o[x.name] ?? null), `${ptr}/${x.name}`, memberLbl(x.name, item), ctx, item, null);
  });
}

/** The unit of a member, such as "days", shown after its control. */
const UNITS: Readonly<Record<string, string>> = {
  days: "creator.unit.days",
  working_days: "creator.unit.working_days",
  years: "creator.unit.years",
};

/** Puts the unit of member `name` after the text control directly in `el`. */
function withUnit(el: HTMLElement, name: string): void {
  const key = UNITS[name];
  if (key !== undefined) addUnit(el, key);
}

/** Puts the unit with catalogue `key` after the text control directly in `el`. */
function addUnit(el: HTMLElement, key: string): void {
  const control = Array.from(el.children).find((c) => c.localName === "input");
  if (key === undefined || !(control instanceof HTMLInputElement)) return;
  const unitId = `${control.id}.unit`;
  const unit = h("span", { class: "fstp-unit", id: unitId }, [t.label(key)]);
  const box = h("div", { class: "fstp-with-unit" });
  control.replaceWith(box);
  box.append(control, unit);
  const described = control.getAttribute("aria-describedby");
  control.setAttribute("aria-describedby", described === null ? unitId : `${described} ${unitId}`);
}

function objectOf(
  shape: Extract<Shape, { t: "object" }>,
  value: unknown,
  ptr: string,
  label: Lbl,
  ctx: Ctx,
  item: string | null,
  id: string | null,
): Node {
  // An object with one member a person fills is shown as that one field,
  // under the object's own label, with its unit after the control: no box
  // around a single field.
  const lone = shape.members.filter((x) => !x.auto);
  const only = lone.length === 1 ? lone[0] : undefined;
  const nodes =
    only === undefined
      ? members(shape.members, value, ptr, ctx, item, id)
      : shape.members.map((x): Node => {
          if (x.auto) return { el: h("span", { hidden: true }), read: (): Read => ok(id) };
          const o = record(value);
          const node = build(x.shape, o === null ? null : (o[x.name] ?? null), `${ptr}/${x.name}`, label, ctx, item, null);
          withUnit(node.el, x.name);
          return node;
        });
  const loneIndex = only === undefined ? -1 : shape.members.indexOf(only);
  const el =
    loneIndex >= 0
      ? (nodes[loneIndex]?.el ?? h("div", {}))
      : h("fieldset", { class: "fstp-group" }, [h("legend", labelAttrs(label), labelKids(label)), ...nodes.map((n) => n.el)]);
  return {
    el,
    read(): Read {
      const { values, problems } = all(nodes.map((n) => n.read()));
      if (problems.length > 0) return { ok: false, problems };
      const out: Record<string, unknown> = {};
      let any = false;
      shape.members.forEach((x, i) => {
        const v = values[i] ?? null;
        if (!x.auto && v !== null) any = true;
        if (!shape.sparse || v !== null) out[x.name] = v;
      });
      return ok(any ? out : null);
    },
  };
}

function taggedOf(
  shape: Extract<Shape, { t: "tagged" }>,
  value: unknown,
  ptr: string,
  label: Lbl,
  ctx: Ctx,
  item: string | null,
): Node {
  const o = record(value);
  const area = h("div", { class: "fstp-variant" });
  let nodes: Node[] = [];
  let kind = typeof o?.["kind"] === "string" ? (o["kind"] as string) : "";
  const fill = (from: unknown): void => {
    const v = shape.variants.find((x) => x.kind === kind);
    nodes = v === undefined ? [] : members(v.members, from, ptr, ctx, item, null);
    area.replaceChildren(...nodes.map((n) => n.el));
  };
  const select = choice(
    shape.variants.map((v) => v.kind),
    kind,
    `${ptr}/kind`,
    memberLbl("kind", item),
    ctx,
    () => {
      const s = select.el.querySelector("select");
      kind = s instanceof HTMLSelectElement ? s.value : "";
      fill(null);
    },
  );
  fill(value);
  const el = h("fieldset", { class: "fstp-group" }, [h("legend", labelAttrs(label), labelKids(label)), select.el, area]);
  return {
    el,
    read(): Read {
      if (kind === "") return ok(null);
      const v = shape.variants.find((x) => x.kind === kind);
      const { values, problems } = all(nodes.map((n) => n.read()));
      if (problems.length > 0) return { ok: false, problems };
      const out: Record<string, unknown> = { kind };
      (v?.members ?? []).forEach((x, i) => {
        out[x.name] = values[i] ?? null;
      });
      return ok(out);
    },
  };
}

/**
 * Builds the editor of `shape` at `ptr`. `item` is the number of the
 * list item the editor sits in, for its labels, and `id` the numbered id
 * of that item.
 */
function build(shape: Shape, value: unknown, ptr: string, label: Lbl, ctx: Ctx, item: string | null, id: string | null): Node {
  switch (shape.t) {
    case "text":
    case "amount":
    case "percent":
    case "int":
    case "date":
      return leaf(shape, value, ptr, label, ctx);
    case "bool":
      return checkbox(value, ptr, label, ctx);
    case "enum":
      return choice(shape.options, value, ptr, label, ctx);
    case "usual":
      return usualOf(shape.options, shape.preset, value, ptr, label, ctx);
    case "delay":
      return delayOf(shape.now, value, ptr, label, ctx);
    case "fixed":
      return fixedOf(shape.value, shape.fact, value, ptr, label);
    case "set":
      return tokenSet(shape.options, value, ptr, label, ctx);
    case "list":
      return listOf(shape.item, value, ptr, label, ctx);
    case "object":
      return objectOf(shape, value, ptr, label, ctx, item, id);
    case "tagged":
      return taggedOf(shape, value, ptr, label, ctx, item);
  }
}

/** One built field editor. */
export interface FieldEditor {
  /** The field's element, `[data-field="<key>"]` when built with `mark`. */
  readonly root: HTMLElement;
  /** Where a page adds notes and actions of the field, after its controls. */
  readonly notes: HTMLElement;
  /** Reads the value, or the problems of the values a person entered. */
  read(): Read;
  /** Whether a person changed a control since the editor was built. */
  touched(): boolean;
  /** The canonical text of the value the editor was built with. */
  readonly initial: string;
}

// ---------------------------------------------------------------------------
// Values shown as facts
// ---------------------------------------------------------------------------

/** One label and value row of a fact. */
function factRow(label: Label | string, value: string): HTMLElement {
  return h("div", {}, [h("dt", {}, [label]), h("dd", {}, [value])]);
}

/** A fact of field `key`: its rows and an optional note under them. A fact of several rows has the field's name over them. */
function factBlock(key: string, rows: readonly HTMLElement[], note: Label | null = null): HTMLElement {
  return h("div", { class: "fstp-field", "data-field": key, "data-fact": "" }, [
    ...(rows.length > 1 ? [h("p", { class: "fstp-fact-title" }, [fieldLabel(key)])] : []),
    h("dl", { class: "review-saved" }, rows),
    ...(note === null ? [] : [h("p", { class: "fstp-hint" }, [note])]),
  ]);
}

/**
 * A token the platform holds for a value no list offers, in words: the
 * catalogue's words when it has them, else the token as a plain phrase.
 */
export function tokenWords(token: string): string {
  return labelOr(`creator.token.${token}`, () => nameWords(token) as Label);
}

/** A string member of `o`, or null. */
function text(o: Readonly<Record<string, unknown>>, name: string): string | null {
  const v = o[name];
  return typeof v === "string" && v !== "" ? v : null;
}

/**
 * A closed choice the platform offers with one option only, once the draft
 * holds it: nothing is left to choose, so it shows as a fact. Null for
 * any other field or value.
 */
function singleChoiceFact(def: FieldDef, value: unknown): HTMLElement | null {
  const sh = def.shape;
  const only = (sh.t === "enum" || sh.t === "set") && sh.options.length === 1 ? sh.options[0] : undefined;
  if (only === undefined) return null;
  const held = sh.t === "enum" ? value === only : Array.isArray(value) && value.length === 1 && value[0] === only;
  return held ? factBlock(def.key, [factRow(fieldLabel(def.key), optionLabel(only))]) : null;
}

/**
 * The funder profile of a draft, as a fact: the platform sets it when the
 * draft opens and knows one profile, so a person never types it. Null for
 * a value of any other shape.
 */
function profileFact(def: FieldDef, value: unknown): HTMLElement | null {
  const o = record(value);
  if (def.key !== "funder.p53_funder_profile" || o === null) return null;
  const id = text(o, "profile");
  const version = o["version"];
  if (id === null || typeof version !== "number" || !Number.isSafeInteger(version)) return null;
  const name = labelOr(`creator.profile.${id}`, () => t.label("creator.profile.unknown", { profile: id }));
  return factBlock(def.key, [factRow(t.label("creator.fact.profile"), t.label("creator.fact.profile_value", { name, version: String(version) }))], t.label("creator.fact.profile_hint"));
}

/**
 * The AI model, the signing provider and the contract template, which no
 * list of supported values offers: the value the draft holds, in words.
 * Null for an empty value or one of another shape, which then shows in
 * its editor.
 */
function tokenFact(def: FieldDef, value: unknown): HTMLElement | null {
  if (def.key === "contract.p49_signing_provider") {
    return typeof value === "string" && value !== "" ? factBlock(def.key, [factRow(fieldLabel(def.key), tokenWords(value))]) : null;
  }
  const o = record(value);
  if (o === null) return null;
  if (def.key === "evaluation.p21_inference") {
    const provider = text(o, "provider");
    const primary = text(o, "primary");
    const fallbacks = o["fallbacks"];
    if (provider === null || primary === null || !Array.isArray(fallbacks) || !fallbacks.every((x) => typeof x === "string")) return null;
    return factBlock(def.key, [
      factRow(memberLabel("provider"), tokenWords(provider)),
      factRow(memberLabel("primary"), tokenWords(primary)),
      factRow(memberLabel("fallbacks"), fallbacks.length === 0 ? t.label("creator.fact.none") : (fallbacks as string[]).map(tokenWords).join(", ")),
    ]);
  }
  if (def.key === "contract.p29_instrument") {
    const instrument = text(o, "instrument");
    const template = record(o["template"]);
    const id = template === null ? null : text(template, "id");
    const version = template?.["version"];
    if (instrument === null || id === null || typeof version !== "number" || !Number.isSafeInteger(version)) return null;
    return factBlock(def.key, [
      factRow(memberLabel("instrument"), optionLabel(instrument)),
      factRow(memberLabel("template"), t.label("creator.fact.template_value", { name: tokenWords(id), version: String(version) })),
    ]);
  }
  return null;
}

/**
 * Field `def` holding `value` as a fact rather than an editor, or null.
 * The funder profile and a closed choice of one option always are. With
 * `tokens`, so are the values no list offers (`tokenFact`).
 */
export function valueFact(def: FieldDef, value: unknown, tokens: boolean): HTMLElement | null {
  return singleChoiceFact(def, value) ?? profileFact(def, value) ?? (tokens ? tokenFact(def, value) : null);
}

/**
 * The editor of field `def`, showing `value`. With `mark`, its root
 * carries `data-field` with the field key. `prefix` makes its control ids
 * unique on the page and must be an identifier. With `facts`, a value
 * `valueFact` shows as a fact is shown so, and kept as it is.
 */
export function fieldEditor(
  def: FieldDef,
  value: unknown,
  opts: { readonly mark: boolean; readonly prefix: string; readonly facts?: boolean },
): FieldEditor {
  const fact = opts.facts === true ? valueFact(def, value, true) : null;
  if (fact !== null) {
    if (!opts.mark) fact.removeAttribute("data-field");
    return { root: fact, notes: h("div", { class: "fstp-notes" }), read: () => ok(value), touched: () => false, initial: canonicalJson(value) ?? "" };
  }
  let touched = false;
  const ctx: Ctx = {
    prefix: opts.prefix,
    touch: () => {
      touched = true;
    },
  };
  const node = build(def.shape, value, "", plain(fieldLabel(def.key)), ctx, null, null);
  // SA-13: the field's help sits beside its label or legend. Members and
  // list items share the field's help.
  const label = Array.from(node.el.children).find((c) => c.localName === "label" || c.localName === "legend");
  if (label instanceof HTMLElement) {
    attachHelp(label, opts.prefix, fieldHelpId(def.key));
  }
  const notes = h("div", { class: "fstp-notes" });
  const attrs: Record<string, string> = { class: "fstp-field" };
  if (opts.mark) {
    attrs["data-field"] = def.key;
  }
  const root = h("div", attrs, [node.el, notes]);
  root.addEventListener("input", ctx.touch);
  root.addEventListener("change", ctx.touch);
  return {
    root,
    notes,
    read: () => node.read(),
    touched: () => touched,
    initial: canonicalJson(value) ?? "",
  };
}

/** The error elements shown for problems, by control. */
const shownErrors = new Map<HTMLElement, HTMLElement>();

/** Removes every problem shown under `scope`. */
export function clearProblems(scope: HTMLElement): void {
  for (const [control, error] of shownErrors) {
    if (scope.contains(control)) {
      clearError(control, error);
      error.remove();
      shownErrors.delete(control);
    }
  }
}

/** Shows each problem under its control, linked to it, and focuses the first. */
export function showProblems(problems: readonly Problem[]): void {
  problems.forEach((p, i) => {
    const id = `${p.control.id}.error`;
    const error = h("p", { id, class: "fstp-field-error" }, [p.message]);
    p.control.parentElement?.append(error);
    linkError(p.control, error);
    shownErrors.set(p.control, error);
    if (i === 0) {
      p.control.focus();
    }
  });
}
