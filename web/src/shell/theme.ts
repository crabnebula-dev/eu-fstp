// The theme switch of every `/app/` page and the tenant logo of its top
// bar (ADR-030 sections 1 and 2).
//
// - The server writes the person's saved choice as `data-theme` on
//   `<html>` before the first paint, so no page flashes the wrong theme.
//   System writes no attribute, and the CSS media query decides.
// - The switch applies a choice at once, then saves it with
//   `me.set_theme`, so it follows the person to every device.
// - The shell carries the tenant logo paths as `<meta>` values of the
//   logo path grammar. The top bar shows them as decorative images
//   beside the visible name, so no tenant text reaches the page here.

export { THEMES, applyTheme, currentTheme, deviceIsDark, effectiveTheme, isTheme, themeAttribute, themeBody, themeOf, toggledTheme, type Theme } from "../auth/theme.js";

/** A logo path of the server's grammar: `/brand/`, 64 hex digits, `.png` or `.webp`. */
const LOGO_PATH = /^\/brand\/[0-9a-f]{64}\.(png|webp)$/;

/** Whether `p` is a logo path the shell may show. */
export function logoPathOk(p: string | null): p is string {
  return p !== null && LOGO_PATH.test(p);
}

/** The tenant logo paths of the shell document, light and dark. Dark is null when it equals light. */
export function shellLogos(doc: Pick<Document, "querySelector">): { readonly light: string | null; readonly dark: string | null } {
  const read = (name: string): string | null => {
    const v = doc.querySelector(`meta[name="${name}"]`)?.getAttribute("content") ?? null;
    return logoPathOk(v) ? v : null;
  };
  const light = read("fstp-logo-light");
  const dark = read("fstp-logo-dark");
  return { light, dark: dark === light ? null : dark };
}
