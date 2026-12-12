// The types every component of the kit shares (ADR-014).
//
// A component takes one typed props object. Its words come from the
// caller as catalogue text, so the kit holds no catalogue. Its `id` and
// `data-*` hooks reach the root, or the control of a field, unchanged,
// so page code and the Playwright locators find it as before.

import type { ApprovedText, Label } from "../core/i18n.js";

/** Words a component shows: an interface label or approved wording, never rewrapped. */
export type Text = Label | ApprovedText;

/** The tone of a badge, a banner or a step mark. */
export type Tone = "success" | "warning" | "error" | "info" | "neutral";

/** Feature and test hooks. Every key is a `data-*` name. */
export type DataAttrs = Readonly<Record<`data-${string}`, string>>;

/** The hooks every component takes. */
export interface Hooks {
  readonly id?: string;
  readonly data?: DataAttrs;
}

/** The attributes of `hooks`: its `id`, then its `data-*` pairs. */
export function hookAttrs(hooks: Hooks): Record<string, string> {
  const out: Record<string, string> = { ...(hooks.data ?? {}) };
  if (hooks.id !== undefined) out["id"] = hooks.id;
  return out;
}
