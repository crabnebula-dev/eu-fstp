// Buttons, links styled as buttons, and the row that groups them
// (ADR-014). A button is a native `button`, a link is a native `a`, so
// keyboard and assistive technology behave as the platform defines.
//
// An action button runs its work once per press: while the work runs
// the button is disabled and `aria-busy="true"`, so one click makes one
// request. A thrown error goes to the caller's `onFailure`, never into
// an unhandled rejection.

import { h, safeUrl } from "../core/dom.js";
import { type Hooks, type Text, hookAttrs } from "./types.js";

/**
 * The look of a button or a button-styled link. `link` looks like a
 * link, for a quiet action such as "Add" under a list.
 */
export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "link";

/** The classes of a button or a link styled as one. A small one sits in a row of a list or a table. */
export function buttonClass(variant: ButtonVariant, size: "default" | "small" = "default"): string {
  return size === "small" ? `ui-button ui-button--${variant} ui-button--small` : `ui-button ui-button--${variant}`;
}

interface ButtonBase extends Hooks {
  readonly label: Text;
  readonly variant: ButtonVariant;
  /** Defaults to `default`, one control high. */
  readonly size?: "default" | "small";
  readonly disabled?: boolean;
  /** The id of an element that describes the button, such as a hint. */
  readonly describedBy?: string;
}

/** A button that runs `onPress` once per press, and hands a thrown error to `onFailure`. */
export interface ActionButtonProps extends ButtonBase {
  readonly kind: "action";
  readonly onPress: () => Promise<void> | void;
  readonly onFailure: (e: unknown) => void;
}

/** The submit button of a form. */
export interface SubmitButtonProps extends ButtonBase {
  readonly kind: "submit";
}

/** A `type="button"` whose listener the caller adds. */
export interface PlainButtonProps extends ButtonBase {
  readonly kind: "plain";
}

/** A same-origin link styled as a button. */
export interface LinkButtonProps extends ButtonBase {
  readonly kind: "link";
  readonly href: string;
}

/** What `button` builds. */
export type ButtonProps = ActionButtonProps | SubmitButtonProps | PlainButtonProps | LinkButtonProps;

/**
 * Runs `act` with `el` disabled and busy, then restores it. A second
 * call while the first runs is not made by a click, since the button is
 * disabled. An error from `act` is passed on.
 */
export async function whileBusy(el: HTMLButtonElement, act: () => Promise<void> | void): Promise<void> {
  const wasDisabled = el.disabled;
  el.disabled = true;
  el.setAttribute("aria-busy", "true");
  try {
    await act();
  } finally {
    el.disabled = wasDisabled;
    el.removeAttribute("aria-busy");
  }
}

function buttonEl(p: ActionButtonProps | SubmitButtonProps | PlainButtonProps): HTMLButtonElement {
  const attrs: Record<string, string | boolean> = {
    ...hookAttrs(p),
    type: p.kind === "submit" ? "submit" : "button",
    class: buttonClass(p.variant, p.size),
    disabled: p.disabled === true,
  };
  if (p.describedBy !== undefined) attrs["aria-describedby"] = p.describedBy;
  const el = h("button", attrs, [p.label]);
  if (!(el instanceof HTMLButtonElement)) throw new TypeError("the document did not create a button");
  return el;
}

/**
 * A button or a button-styled link. A link whose `href` is not a safe
 * URL becomes a `span` with the same words, so a bad path never becomes
 * a link.
 */
export function button(p: LinkButtonProps): HTMLElement;
export function button(p: ActionButtonProps | SubmitButtonProps | PlainButtonProps): HTMLButtonElement;
export function button(p: ButtonProps): HTMLElement;
export function button(p: ButtonProps): HTMLElement {
  switch (p.kind) {
    case "link": {
      const safe = safeUrl(p.href);
      const attrs: Record<string, string> = { ...hookAttrs(p), class: buttonClass(p.variant, p.size) };
      if (p.describedBy !== undefined) attrs["aria-describedby"] = p.describedBy;
      return safe === null ? h("span", attrs, [p.label]) : h("a", { ...attrs, href: safe }, [p.label]);
    }
    case "action": {
      const el = buttonEl(p);
      el.addEventListener("click", () => {
        if (el.disabled) return;
        whileBusy(el, p.onPress).catch(p.onFailure);
      });
      return el;
    }
    case "submit":
    case "plain":
      return buttonEl(p);
    default: {
      const never: never = p;
      throw new Error(`unknown button kind ${String(never)}`);
    }
  }
}

/** What `buttonGroup` builds. */
export interface ButtonGroupProps extends Hooks {
  /** The buttons in reading order. At most one is primary. */
  readonly buttons: readonly HTMLElement[];
  readonly align?: "start" | "end";
}

/** A row of buttons in reading order. It refuses a second primary button, so a row keeps one strong action. */
export function buttonGroup(p: ButtonGroupProps): HTMLElement {
  const primaries = p.buttons.filter((b) => (b.getAttribute("class") ?? "").split(" ").includes("ui-button--primary"));
  if (primaries.length > 1) throw new RangeError("a button group holds at most one primary button");
  const cls = p.align === "end" ? "ui-button-group ui-button-group--end" : "ui-button-group";
  return h("div", { ...hookAttrs(p), class: cls }, p.buttons);
}

/** The glyph of an icon button, drawn by the style sheet. */
export type IconGlyph = "remove";

/** What `iconButton` builds. */
export interface IconButtonProps extends Hooks {
  readonly icon: IconGlyph;
  /** The button's whole name, such as "Remove item 2 of Criteria". */
  readonly label: Text;
}

/**
 * A small `type="button"` that shows a glyph only, such as the remove
 * cross of a list row. Its `aria-label` is its name, so assistive
 * technology reads what it does and to which item. The glyph comes from
 * the style sheet, so no text node competes with the name.
 */
export function iconButton(p: IconButtonProps): HTMLButtonElement {
  const el = h("button", { ...hookAttrs(p), type: "button", class: `ui-icon-button ui-icon-button--${p.icon}`, "aria-label": p.label });
  if (!(el instanceof HTMLButtonElement)) throw new TypeError("the document did not create a button");
  return el;
}
