import { h } from "./dom.js";

/** The theme choices, in the order the switch shows them. */
export const THEMES = ["system", "light", "dark"] as const;

/** One theme choice. */
export type Theme = (typeof THEMES)[number];

/** Whether `s` names a theme choice. */
export function isTheme(s: string): s is Theme {
  return (THEMES as readonly string[]).includes(s);
}

/** The `data-theme` value of a choice, or null for System. */
export function themeAttribute(t: Theme): "light" | "dark" | null {
  return t === "system" ? null : t;
}

/** The choice a `data-theme` value stands for. Anything else is System. */
export function themeOf(attribute: string | null): Theme {
  return attribute === "light" || attribute === "dark" ? attribute : "system";
}

/** The body of `me.set_theme`. */
export function themeBody(t: Theme): { readonly theme: Theme } {
  return { theme: t };
}

/** The choice on show now. */
export function currentTheme(): Theme {
  return themeOf(document.documentElement.getAttribute("data-theme"));
}

/** Shows `t` at once. */
export function applyTheme(t: Theme): void {
  const a = themeAttribute(t);
  if (a === null) {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", a);
  }
}

/** Whether the device asks for a dark page (`prefers-color-scheme: dark`). */
export function deviceIsDark(): boolean {
  const mm = (globalThis as { readonly matchMedia?: unknown }).matchMedia;
  if (typeof mm !== "function") {
    return false;
  }
  const q: unknown = (mm as (query: string) => unknown).call(globalThis, "(prefers-color-scheme: dark)");
  return typeof q === "object" && q !== null && (q as { readonly matches?: unknown }).matches === true;
}

/** The theme on screen: the saved choice, or the device's when the choice is System. */
export function effectiveTheme(choice: Theme, deviceDark: boolean): "light" | "dark" {
  return choice === "system" ? (deviceDark ? "dark" : "light") : choice;
}

/** The explicit choice a click on the theme button makes: the opposite of what shows. */
export function toggledTheme(choice: Theme, deviceDark: boolean): "light" | "dark" {
  return effectiveTheme(choice, deviceDark) === "dark" ? "light" : "dark";
}

/** The signed-in header control shared by the app and security pages. */
export function themeSwitch(save: (t: Theme) => Promise<boolean>, label: (next: "light" | "dark") => string): HTMLElement {
  const button = h("button", { type: "button", class: "theme-toggle", "data-slot": "theme" });
  button.append(h("span", { class: "theme-toggle-icon", "aria-hidden": "true" }));
  const show = (): void => {
    const showing = effectiveTheme(currentTheme(), deviceIsDark());
    const next = showing === "dark" ? "light" : "dark";
    const name = label(next);
    button.setAttribute("aria-label", name);
    button.setAttribute("title", name);
    button.setAttribute("data-theme-showing", showing);
  };
  button.addEventListener("click", () => {
    const next = toggledTheme(currentTheme(), deviceIsDark());
    applyTheme(next);
    show();
    void save(next);
  });
  show();
  return button;
}
