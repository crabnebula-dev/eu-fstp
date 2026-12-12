// A row's action menu (ADR-014, R-NF-03, WCAG 2.2 SC 2.1.1 and 2.4.3).
//
// One menu button opens a list of actions under it. The button carries
// `aria-haspopup="menu"` and `aria-expanded`; the list is a `menu` of
// `menuitem` buttons. Escape, Tab, a click outside or a chosen action
// closes it, and Escape returns focus to the menu button. The arrow
// keys, Home and End move between the actions. A destructive action
// goes last, in the danger colour.

import { h } from "../core/dom.js";
import { type Hooks, type Text, hookAttrs } from "./types.js";

/** One action of a row. Its hooks go on its button. */
export interface MenuAction extends Hooks {
  readonly label: Text;
  /** A destructive action: shown in red, after the others. */
  readonly danger?: boolean;
  readonly onPress: () => Promise<void> | void;
}

/** What `actionMenu` builds. Its hooks go on the menu button. */
export interface ActionMenuProps extends Hooks {
  /** The menu button's words, such as "Actions". */
  readonly label: Text;
  /** The menu button's accessible name, naming the row, such as "Actions for Ada". */
  readonly name?: Text;
  readonly actions: readonly MenuAction[];
  /** Where an action's thrown error goes. */
  readonly onFailure: (e: unknown) => void;
}

let sequence = 0;

/** The actions in the order the menu shows them: the others first, destructive ones last. */
export function menuOrder(actions: readonly MenuAction[]): readonly MenuAction[] {
  return [...actions.filter((a) => a.danger !== true), ...actions.filter((a) => a.danger === true)];
}

/** A menu button and the menu of `actions` it opens. */
export function actionMenu(p: ActionMenuProps): HTMLElement {
  sequence += 1;
  const menuId = `ui-menu-${String(sequence)}`;
  const trigger = h(
    "button",
    {
      ...hookAttrs(p),
      type: "button",
      class: "ui-button ui-button--secondary ui-button--small ui-menu__button",
      "aria-haspopup": "menu",
      "aria-expanded": "false",
      "aria-controls": menuId,
      ...(p.name === undefined ? {} : { "aria-label": p.name }),
    },
    [p.label],
  );
  const items = menuOrder(p.actions).map((a) => {
    const cls = a.danger === true ? "ui-menu__item ui-menu__item--danger" : "ui-menu__item";
    const el = h("button", { ...hookAttrs(a), type: "button", role: "menuitem", tabindex: "-1", class: cls }, [a.label]);
    return { action: a, el };
  });
  const menu = h(
    "ul",
    { id: menuId, role: "menu", class: "ui-menu__list", hidden: true },
    items.map((i) => h("li", { role: "none" }, [i.el])),
  );
  const root = h("div", { class: "ui-menu" }, [trigger, menu]);

  // While an action runs the menu button is busy, not disabled, so it
  // keeps focus; presses are ignored until the action settles.
  let pending = false;
  const isOpen = (): boolean => trigger.getAttribute("aria-expanded") === "true";
  const onOutside = (ev: Event): void => {
    const target = ev.target;
    if (target instanceof Node && root.contains(target)) return;
    close(false);
  };
  const close = (refocus: boolean): void => {
    if (!isOpen()) return;
    trigger.setAttribute("aria-expanded", "false");
    menu.hidden = true;
    document.removeEventListener("click", onOutside, true);
    if (refocus) trigger.focus();
  };
  const open = (focusLast: boolean): void => {
    trigger.setAttribute("aria-expanded", "true");
    menu.hidden = false;
    document.addEventListener("click", onOutside, true);
    const first = focusLast ? items[items.length - 1] : items[0];
    first?.el.focus();
  };
  const move = (from: number, by: number): void => {
    const n = items.length;
    if (n === 0) return;
    items[(from + by + n) % n]?.el.focus();
  };

  trigger.addEventListener("click", () => {
    if (pending) return;
    if (isOpen()) close(true);
    else open(false);
  });
  trigger.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      open(ev.key === "ArrowUp");
    }
  });
  items.forEach((item, index) => {
    item.el.addEventListener("click", () => {
      close(true);
      if (pending) return;
      pending = true;
      trigger.setAttribute("aria-busy", "true");
      Promise.resolve()
        .then(() => item.action.onPress())
        .catch(p.onFailure)
        .finally(() => {
          pending = false;
          trigger.removeAttribute("aria-busy");
        });
    });
    item.el.addEventListener("keydown", (ev) => {
      switch (ev.key) {
        case "Escape":
          ev.preventDefault();
          close(true);
          break;
        case "Tab":
          close(false);
          break;
        case "ArrowDown":
          ev.preventDefault();
          move(index, 1);
          break;
        case "ArrowUp":
          ev.preventDefault();
          move(index, -1);
          break;
        case "Home":
          ev.preventDefault();
          items[0]?.el.focus();
          break;
        case "End":
          ev.preventDefault();
          items[items.length - 1]?.el.focus();
          break;
        default:
          break;
      }
    });
  });
  return root;
}
