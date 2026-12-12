// The interface icons (ADR-014 "Icons"): every shape of the table in
// `web/src/auth/icons.ts` matches the Lucide source file it was copied
// from, and an icon is built in the SVG namespace, hidden from assistive
// technology, with no HTML sink.

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

import { ICON_NAMES, icon, iconShapes } from "../src/auth/icons.js";
import { asFake, freshDom, sinkUses } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";
import { REPO_DIR } from "./support/paths.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const SOURCE = join(REPO_DIR, "third_party", "lucide", "1.75.0", "icons");

/** The shapes of one Lucide source file, in order, as tag and attributes. */
function sourceShapes(name: string): [string, Record<string, string>][] {
  const text = readFileSync(join(SOURCE, `${name}.svg`), "utf8");
  const out: [string, Record<string, string>][] = [];
  for (const m of text.matchAll(/<(path|circle|rect|polyline|line|ellipse|polygon)\b([^>]*)\/>/g)) {
    const attrs: Record<string, string> = {};
    for (const a of (m[2] ?? "").matchAll(/([a-z-]+)="([^"]*)"/g)) {
      attrs[a[1] ?? ""] = a[2] ?? "";
    }
    out.push([m[1] ?? "", attrs]);
  }
  return out;
}

/** ADR-014: the icon table holds exactly the source files, shape for shape. */
test("adr014_icon_table_matches_the_lucide_source_files", () => {
  const files = readdirSync(SOURCE)
    .filter((f) => f.endsWith(".svg"))
    .map((f) => f.slice(0, -4))
    .sort();
  eq([...ICON_NAMES].sort(), files, "one table entry per source file");
  for (const name of ICON_NAMES) {
    const want = sourceShapes(name);
    assert(want.length > 0, `${name} has shapes`);
    eq(iconShapes(name).map(([t, a]) => [t, { ...a }]), want, `${name} matches its source file`);
  }
});

/** ADR-014: an icon is SVG built with `createElementNS`, decorative, and drawn in the text colour. */
test("adr014_icon_is_decorative_svg_built_without_markup", () => {
  freshDom();
  for (const name of ICON_NAMES) {
    const svg = asFake(icon(name));
    eq(svg.localName, "svg", `${name} is an svg element`);
    eq(svg.namespaceURI, SVG_NS, `${name} is in the SVG namespace`);
    eq(svg.getAttribute("aria-hidden"), "true", `${name} is hidden from assistive technology`);
    eq(svg.getAttribute("stroke"), "currentColor", `${name} takes the text colour`);
    eq(svg.getAttribute("class"), "ui-icon", `${name} has the icon class`);
    const shapes = svg.descendants();
    eq(shapes.length, iconShapes(name).length, `${name} has one element per shape`);
    eq(shapes.every((s) => s.namespaceURI === SVG_NS), true, `every shape of ${name} is SVG`);
  }
  eq(sinkUses, [], "no HTML sink");
});
