// Fields, choices and form errors (ADR-014, R-NF-03, WCAG 2.2 SC 3.3.1).
//
// Every control has a bound label. A hint is joined to the control by
// `aria-describedby`, and so is an error while it shows, with
// `aria-invalid="true"` (`core/a11y.ts`). An error summary links to each
// field in error and takes focus.

import { clearError, linkError } from "../core/a11y.js";
import { whileBusy } from "./button.js";
import { type AttrValue, type Child, h } from "../core/dom.js";
import type { DataAttrs, Text } from "./types.js";
import { amountText, groupedAmount, parseAmount, ungroupedAmount } from "../core/money.js";

/** `h` for an element whose type the caller needs. */
function typed<E extends HTMLElement>(
  ctor: abstract new () => E,
  tag: string,
  attrs: Readonly<Record<string, AttrValue>>,
  children: readonly Child[] = [],
): E {
  const el = h(tag, attrs, children);
  if (!(el instanceof ctor)) throw new TypeError(`the document did not create a ${tag} element`);
  return el;
}

/** An `<input>`. */
export function inputEl(attrs: Readonly<Record<string, AttrValue>>): HTMLInputElement {
  return typed(HTMLInputElement, "input", attrs);
}

/** A `<textarea>`. */
export function textareaEl(attrs: Readonly<Record<string, AttrValue>>): HTMLTextAreaElement {
  return typed(HTMLTextAreaElement, "textarea", attrs);
}

/** A `<select>` with its options. */
export function selectEl(attrs: Readonly<Record<string, AttrValue>>, options: readonly Child[]): HTMLSelectElement {
  return typed(HTMLSelectElement, "select", attrs, options);
}

/** A `<form>` the page validates itself, so the browser shows no bubbles of its own. */
export function formEl(id: string, children: readonly Child[]): HTMLFormElement {
  return typed(HTMLFormElement, "form", { id, novalidate: true }, children);
}

/** A field: its root with the label, the hint and the error, and its control. */
export interface FieldHandle<E extends HTMLElement> {
  readonly root: HTMLElement;
  readonly control: E;
  /** The error line, `#<id>-error`, hidden while empty. */
  readonly error: HTMLElement;
  /** Shows `message` as the field's error, linked to the control, or clears it with null. */
  setError(message: string | null): void;
}

/** What every field takes. Its `id` and `data` go on the control. */
interface FieldBase {
  readonly id: string;
  readonly data?: DataAttrs;
  readonly label: Text;
  /** Defaults to the id. */
  readonly name?: string;
  readonly hint?: string;
  readonly maxLength?: number;
  readonly required?: boolean;
  readonly value?: string;
}

/** What `textField` builds. */
export interface TextFieldProps extends FieldBase {
  readonly type?: "text" | "email" | "date" | "number" | "search" | "url";
  readonly autocomplete?: string;
  readonly inputmode?: "text" | "numeric" | "decimal" | "email";
  /** More control attributes, such as `spellcheck`. `h` still checks each against its allowlist. */
  readonly extra?: Readonly<Record<string, AttrValue>>;
}

/** What `textArea` builds. */
export interface TextAreaProps extends FieldBase {
  /** Defaults to 6. */
  readonly rows?: number;
}

/** Shows `message` in `error`, linked to `control`, or clears it with null. */
export function showFieldError(control: HTMLElement, error: HTMLElement, message: string | null): void {
  if (message === null) {
    error.textContent = "";
    error.hidden = true;
    clearError(control, error);
    return;
  }
  error.textContent = message;
  error.hidden = false;
  linkError(control, error);
}

function controlAttrs(p: FieldBase): Record<string, AttrValue> {
  const attrs: Record<string, AttrValue> = { ...(p.data ?? {}), id: p.id, name: p.name ?? p.id };
  if (p.maxLength !== undefined) attrs["maxlength"] = String(p.maxLength);
  if (p.required === true) attrs["required"] = true;
  if (p.hint !== undefined) attrs["aria-describedby"] = `${p.id}-hint`;
  return attrs;
}

function field<E extends HTMLElement>(p: FieldBase, control: E): FieldHandle<E> {
  const error = h("p", { id: `${p.id}-error`, class: "ui-field__error", hidden: true });
  const kids: Child[] = [h("label", { for: p.id, class: "ui-field__label" }, [p.label])];
  if (p.hint !== undefined) kids.push(h("p", { id: `${p.id}-hint`, class: "ui-field__hint" }, [p.hint]));
  kids.push(error, control);
  return {
    root: h("div", { class: "ui-field" }, kids),
    control,
    error,
    setError(message) {
      showFieldError(control, error, message);
    },
  };
}

/** A labelled single-line input, with an optional hint and a hidden error. */
export function textField(p: TextFieldProps): FieldHandle<HTMLInputElement> {
  const attrs: Record<string, AttrValue> = { ...controlAttrs(p), type: p.type ?? "text" };
  if (p.autocomplete !== undefined) attrs["autocomplete"] = p.autocomplete;
  if (p.inputmode !== undefined) attrs["inputmode"] = p.inputmode;
  const control = inputEl({ ...attrs, ...(p.extra ?? {}) });
  if (p.value !== undefined) control.value = p.value;
  return field(p, control);
}

/** A labelled text area, with an optional hint and a hidden error. */
export function textArea(p: TextAreaProps): FieldHandle<HTMLTextAreaElement> {
  const control = textareaEl({ ...controlAttrs(p), rows: String(p.rows ?? 6) });
  if (p.value !== undefined) control.value = p.value;
  return field(p, control);
}

/** What `selectField` builds. */
export interface SelectFieldProps extends FieldBase {
  /** The `option` elements, in order. */
  readonly options: readonly Child[];
}

/** A labelled `select`, with an optional hint and a hidden error. */
export function selectField(p: SelectFieldProps): FieldHandle<HTMLSelectElement> {
  const control = selectEl(controlAttrs(p), p.options);
  if (p.value !== undefined) control.value = p.value;
  return field(p, control);
}

/** What `choice` builds. */
export interface ChoiceProps {
  readonly id: string;
  readonly data?: DataAttrs;
  readonly type: "radio" | "checkbox";
  readonly name: string;
  readonly label: Text;
  readonly value?: string;
  /** Never preset unless the caller says so. */
  readonly checked?: boolean;
}

/** A radio button or a checkbox with its label after it. */
export function choice(p: ChoiceProps): { readonly root: HTMLElement; readonly control: HTMLInputElement } {
  const attrs: Record<string, AttrValue> = { ...(p.data ?? {}), id: p.id, name: p.name, type: p.type, checked: p.checked === true };
  if (p.value !== undefined) attrs["value"] = p.value;
  const control = inputEl(attrs);
  return { root: h("div", { class: "ui-choice" }, [control, h("label", { for: p.id }, [p.label])]), control };
}

/** One entry of an error summary: the field to focus and its message. */
export interface SummaryItem {
  readonly target: HTMLElement;
  readonly message: string;
}

/** An error summary with a link to each field in error. */
export interface ErrorSummary {
  readonly root: HTMLElement;
  /** Lists `items` and moves focus to the summary. An empty list hides it. */
  show(items: readonly SummaryItem[]): void;
  /** Hides the summary. */
  clear(): void;
}

/** A hidden error summary `#<id>`, headed by `heading`. */
export function errorSummary(id: string, heading: Text): ErrorSummary {
  const list = h("ul", {});
  const root = h(
    "div",
    { id, role: "alert", tabindex: "-1", class: "ui-error-summary", "aria-labelledby": `${id}-heading`, hidden: true },
    [h("h2", { id: `${id}-heading` }, [heading]), list],
  );
  const clear = (): void => {
    root.hidden = true;
    list.replaceChildren();
  };
  return {
    root,
    show(items) {
      if (items.length === 0) {
        clear();
        return;
      }
      list.replaceChildren(
        ...items.map((i) => {
          const tid = i.target.getAttribute("id");
          if (tid === null || tid === "") return h("li", {}, [i.message]);
          const a = h("a", { href: `#${tid}` }, [i.message]);
          a.addEventListener("click", (ev) => {
            ev.preventDefault();
            i.target.focus();
          });
          return h("li", {}, [a]);
        }),
      );
      root.hidden = false;
      root.focus();
    },
    clear,
  };
}

/** One error of `formErrors`: the control, its message, and where the message goes. */
export interface ShownError {
  readonly control: HTMLElement;
  readonly message: string;
  /** The message goes after this element. The control by default. */
  readonly after?: HTMLElement;
}

/** The errors of one form. */
export interface FormErrors {
  /** Shows `errors` in form order, after removing the earlier ones, and moves focus to the summary. */
  show(errors: readonly ShownError[]): void;
  /** Removes every shown error. */
  clear(): void;
}

/**
 * The errors of `form`: an error summary `#<summaryId>` at the top of
 * the form, and a message after each field in error, linked to it.
 */
export function formErrors(form: HTMLElement, summaryId: string, heading: Text): FormErrors {
  const summary = errorSummary(summaryId, heading);
  let shown: { readonly control: HTMLElement; readonly el: HTMLElement }[] = [];
  const clear = (): void => {
    for (const { control, el } of shown) {
      clearError(control, el);
      el.remove();
    }
    shown = [];
    summary.clear();
    summary.root.remove();
  };
  return {
    show(errors) {
      clear();
      if (errors.length === 0) return;
      const used = new Set<string>();
      for (const e of errors) {
        const base = `${e.control.getAttribute("id") ?? "field"}-message`;
        let errId = base;
        for (let n = 2; used.has(errId); n += 1) errId = `${base}-${String(n)}`;
        used.add(errId);
        const el = h("p", { id: errId, class: "ui-field__error" }, [e.message]);
        (e.after ?? e.control).after(el);
        linkError(e.control, el);
        shown.push({ control: e.control, el });
      }
      form.prepend(summary.root);
      summary.show(errors.map((e) => ({ target: e.control, message: e.message })));
    },
    clear,
  };
}

/**
 * Wires the submit of `form`: the browser's own submit is stopped, and
 * `go` runs with `submit` disabled and busy, once per submit. A thrown
 * error goes to `onFailure`, never into an unhandled rejection.
 */
export function onSubmit(
  form: HTMLFormElement,
  submit: HTMLButtonElement,
  go: () => Promise<void>,
  onFailure: (e: unknown) => void,
): void {
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    whileBusy(submit, go).catch(onFailure);
  });
}

/**
 * Lays a field out with one button beside its control: the label above,
 * then the control and the button on one row, top and bottom aligned,
 * both one control high. Under 480 px they stack (`site/ui.css`).
 * Answers the field's root.
 */
export function inlineField(field: FieldHandle<HTMLElement>, action: HTMLElement): HTMLElement {
  const row = h("div", { class: "ui-inline-field__row" });
  field.control.replaceWith(row);
  row.append(field.control, action);
  field.root.classList.add("ui-inline-field");
  return field.root;
}

/** The select value of "Other" in `selectOrOther`. No listed value starts with `_`. */
export const OTHER_VALUE = "_other";

/** One listed value of `selectOrOther`: what is sent and what the person reads. */
export interface ListedValue {
  readonly value: string;
  readonly label: Text;
}

/** What `selectOrOther` builds. */
export interface SelectOrOtherProps {
  readonly id: string;
  readonly label: Text;
  readonly hint?: string;
  /** The empty first option, such as "Choose a licence". */
  readonly choose: Text;
  readonly options: readonly ListedValue[];
  /** The "Other" option. */
  readonly other: Text;
  /** The label of the field that takes any other value. */
  readonly otherLabel: Text;
  /** A stored value: its option, or "Other" with it filled in. */
  readonly value?: string;
}

/** A select of listed values with "Other", and the field that takes any other value. */
export interface SelectOrOtherHandle extends FieldHandle<HTMLSelectElement> {
  readonly otherControl: HTMLInputElement;
  /** The chosen value, the trimmed "Other" text, or null when nothing is given. */
  read(): string | null;
}

/**
 * The value a `selectOrOther` holds: the chosen listed value, the trimmed
 * text of "Other", or null for no choice or an empty "Other".
 */
export function selectOrOtherValue(listed: readonly string[], choice: string, other: string): string | null {
  if (choice === OTHER_VALUE) {
    const text = other.trim();
    return text === "" ? null : text;
  }
  return listed.includes(choice) ? choice : null;
}

/**
 * A select of the values the platform knows, with "Other" last. Choosing
 * "Other" shows one more field for a value outside the list, so a value
 * the list lacks is never lost.
 */
export function selectOrOther(p: SelectOrOtherProps): SelectOrOtherHandle {
  const listed = p.options.map((o) => o.value);
  const stored = p.value ?? "";
  const kept = stored !== "" && !listed.includes(stored);
  const chosen = kept ? OTHER_VALUE : stored;
  const select = selectField({
    id: p.id,
    label: p.label,
    ...(p.hint === undefined ? {} : { hint: p.hint }),
    value: chosen,
    options: [
      h("option", { value: "" }, [p.choose]),
      ...p.options.map((o) => h("option", { value: o.value }, [o.label])),
      h("option", { value: OTHER_VALUE }, [p.other]),
    ],
  });
  const other = textField({ id: `${p.id}-other`, label: p.otherLabel, autocomplete: "off", value: kept ? stored : "" });
  other.root.hidden = chosen !== OTHER_VALUE;
  select.control.addEventListener("change", () => {
    other.root.hidden = select.control.value !== OTHER_VALUE;
  });
  select.root.append(other.root);
  return {
    ...select,
    otherControl: other.control,
    read: () => selectOrOtherValue(listed, select.control.value, other.control.value),
  };
}

// ---------------------------------------------------------------------------
// Money and dates
// ---------------------------------------------------------------------------

/** What a money or date input holds: nothing, a value in its wire form, or text it cannot send. */
export type InputRead = { readonly kind: "empty" } | { readonly kind: "value"; readonly value: string } | { readonly kind: "bad" };

/** A money or date input: its root to place, its control, and how to read it. */
export interface ValueInput {
  readonly root: HTMLElement;
  readonly control: HTMLInputElement;
  read(): InputRead;
}

/**
 * Reads the text of a money input: an ADR-006 euro amount, as the wire
 * spells it, such as "2000000.00" for "2,000,000.00". Commas that group
 * the whole euros by three are display only; every other spelling is bad.
 */
export function moneyRead(text: string): InputRead {
  const t = ungroupedAmount(text);
  if (t === "") return { kind: "empty" };
  const r = parseAmount(t, "EUR");
  return r.ok ? { kind: "value", value: amountText(r.amount) } : { kind: "bad" };
}

/**
 * A euro amount input: a "€" before it, and the amount with its whole
 * euros grouped, such as 2,000,000.00. When a person leaves it, an amount
 * it can read is shown grouped again. `attrs` go on the control; its
 * `aria-describedby` gains the currency.
 */
export function moneyInput(attrs: Readonly<Record<string, AttrValue>>, value: string): ValueInput {
  const id = typeof attrs["id"] === "string" ? attrs["id"] : "money";
  const currencyId = `${id}.currency`;
  const described = typeof attrs["aria-describedby"] === "string" ? `${attrs["aria-describedby"]} ${currencyId}` : currencyId;
  const control = inputEl({ type: "text", inputmode: "decimal", autocomplete: "off", spellcheck: "false", ...attrs, "aria-describedby": described });
  control.value = groupedAmount(value);
  control.addEventListener("blur", () => {
    const r = moneyRead(control.value);
    if (r.kind === "value") control.value = groupedAmount(r.value);
  });
  const root = h("div", { class: "ui-money" }, [h("span", { class: "ui-money__currency", id: currencyId }, ["€"]), control]);
  return { root, control, read: () => moneyRead(control.value) };
}

/** Reads the value of a date input: a real calendar day `YYYY-MM-DD`, as the wire spells it. */
export function dayRead(text: string): InputRead {
  if (text === "") return { kind: "empty" };
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (m === null) return { kind: "bad" };
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === text ? { kind: "value", value: text } : { kind: "bad" };
}

/**
 * A date input with the browser's own date picker. It shows the day in
 * the reader's format and holds it as `YYYY-MM-DD`, so it needs no format
 * hint. A day the browser cannot read holds the empty text and reports
 * `badInput`, which `read` gives as bad rather than as empty.
 */
export function dateInput(attrs: Readonly<Record<string, AttrValue>>, value: string): ValueInput {
  const control = inputEl({ ...attrs, type: "date" });
  control.value = dayRead(value).kind === "value" ? value : "";
  return {
    root: control,
    control,
    read: () => (control.value === "" && control.validity?.badInput === true ? { kind: "bad" } : dayRead(control.value)),
  };
}
