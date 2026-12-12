// The visible focus ring (R-NF-03, WCAG 2.2 SC 2.4.7 and 2.4.11 as the
// accessibility statement reads them). Every interactive element of the
// kit shows `--focus-outline` when focused from the keyboard. The style
// sheets are read as text; nothing here renders.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { assert, eq, test } from "./support/harness.js";
import { WEB_DIR } from "./support/paths.js";

/** A style sheet without its comments. */
function sheet(...path: string[]): string {
  return readFileSync(join(WEB_DIR, "src", ...path), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
}

/** The rules of `css` as selector and body, outer blocks such as `@media` opened. */
function rules(css: string): { readonly selector: string; readonly body: string }[] {
  const out: { selector: string; body: string }[] = [];
  const re = /([^{}]+)\{([^{}]*)\}/g;
  for (let m = re.exec(css); m !== null; m = re.exec(css)) {
    out.push({ selector: (m[1] ?? "").trim().replace(/\s+/g, " "), body: m[2] ?? "" });
  }
  return out;
}

const NATIVE = ["a", "button", "input", "select", "textarea", "summary", "[tabindex]"];

/** R-NF-03: both token sheets give every native control and every focusable element the focus outline. */
test("r_nf_03_focus_ring_covers_every_native_control", () => {
  for (const path of [["site", "tokens.css"], ["auth", "tokens.css"]]) {
    const global = rules(sheet(...path)).find((r) => r.selector.startsWith("a:focus-visible"));
    assert(global !== undefined, `${path.join("/")}: the global focus rule`);
    const parts = global.selector.split(",").map((s) => s.trim());
    eq(NATIVE.filter((n) => !parts.includes(`${n}:focus-visible`)), [], `${path.join("/")}: every native control`);
    assert(/outline:\s*var\(--focus-outline\)/.test(global.body), `${path.join("/")}: the focus token`);
  }
});

/**
 * R-NF-03: no rule takes the outline away from a focused element, except
 * the page heading and `main`, which take focus from script only, and an
 * SVG link that draws its own ring.
 */
test("r_nf_03_focus_ring_is_never_removed", () => {
  const allowed = new Set([
    "main h1:focus",
    ".page-body > main h1[tabindex=\"-1\"]:focus",
    ".page-body > main[tabindex=\"-1\"]:focus",
    "svg a:focus-visible",
  ]);
  const bad: string[] = [];
  for (const path of [["site", "tokens.css"], ["site", "ui.css"], ["auth", "tokens.css"]]) {
    for (const r of rules(sheet(...path))) {
      if (!/:focus/.test(r.selector) || !/outline:\s*(none|0)\b/.test(r.body)) continue;
      for (const s of r.selector.split(",").map((x) => x.trim())) {
        if (/:focus/.test(s) && !allowed.has(s)) bad.push(`${path.join("/")}: ${s}`);
      }
    }
  }
  eq(bad, [], "no focused element loses its ring");
});

/** R-NF-03: each kit control the sheet styles on hover also has a focus rule, so a keyboard user sees what a mouse user sees. */
test("r_nf_03_focus_ring_on_every_kit_control_with_a_hover_state", () => {
  const css = sheet("site", "ui.css");
  const hovered = new Set<string>();
  for (const m of css.matchAll(/\.(ui-[a-z_-]+?)(?:--[a-z]+)?:hover/g)) hovered.add(m[1] ?? "");
  // A list item that only cancels the hover of its list is not a control.
  hovered.delete("ui-empty-item");
  assert(hovered.size >= 4, "the kit has hover states");
  const missing = [...hovered].filter((c) => !new RegExp(`\\.${c}(--[a-z]+)?:focus-visible`).test(css));
  eq(missing, [], "every hovered kit control has a focus-visible rule");
});
