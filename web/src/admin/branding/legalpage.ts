// The tenant's legal details on the admin branding page (ADR-037; Daniel,
// 2026-11-22, `legal/README.md` Q4). The legal pages behind every footer
// (privacy notice, accessibility statement, imprint, terms of use, Data Act
// information) fill their blanks from these values. A non-technical admin
// fills them here: one plain label and one short hint per field, and any
// field may stay empty, which the pages show as "[not set: ...]".
// `tenant.set_legal_details` is not high-risk (Daniel, 2026-11-23): a
// signed-in tenant admin saves directly, with no step-up.

import { h } from "../../core/dom.js";
import type { I18n } from "../../core/i18n.js";
import { act, anyObject } from "../../grant/kit.js";
import type { Frame, PageEnv } from "../../reviewer/kit.js";

import { MAX_LEGAL_BYTES, LEGAL_KEYS, LEGAL_DETAILS_PATH, legalDetailsBody, decodeLegalDetails } from "./legaldetails.js";
import { button } from "../../ui/button.js";
import { formEl, onSubmit, textField } from "../../ui/form.js";
import { card } from "../../ui/layout.js";
export { MAX_LEGAL_BYTES, LEGAL_KEYS, LEGAL_DETAILS_PATH, plainLegalValue, legalDetailsBody, decodeLegalDetails } from "./legaldetails.js";

/** The "Legal details" section of the branding page. */
export function legalSection(env: PageEnv, t: I18n, f: Frame): HTMLElement {
  const fields = LEGAL_KEYS.map((k) => {
    const id = `legal-${k.replaceAll("_", "-")}`;
    const hintId = `${id}-hint`;
    const field = textField({ id, label: t.label(`admin.branding.legal.${k}`), autocomplete: "off", extra: {
      maxlength: String(MAX_LEGAL_BYTES),
      "aria-describedby": hintId,
    } });
    field.root.append(h("span", { id: hintId, class: "fstp-hint" }, [t.label(`admin.branding.legal.${k}.hint`)]));
    return { key: k, field };
  });
  void (async () => {
    try {
      const r = await fetch(LEGAL_DETAILS_PATH, { credentials: "same-origin", cache: "no-store", redirect: "error" });
      const d = r.ok ? decodeLegalDetails(await r.json()) : {};
      for (const { key, field } of fields) {
        const v = d[key];
        if (v !== undefined && field.control.value === "") {
          field.control.value = v;
        }
      }
    } catch {
      // No values shown: the admin types them.
    }
  })();
  const save = button({ kind: "submit", id: "legal-save", label: t.label("admin.branding.legal.save"), variant: "primary" });
  save.className = "fstp-primary";
  const form = formEl("legal-form", [...fields.map((x) => x.field.root), save]);
  onSubmit(form, save, async () => {
    const values: Record<string, string> = {};
    for (const { key, field } of fields) {
      values[key] = field.control.value;
    }
    const { body, bad } = legalDetailsBody(values);
    if (body === null) {
      f.alert(t.label("admin.branding.legal.invalid", { field: t.label(`admin.branding.legal.${bad ?? "legal_name"}`) }));
      return;
    }
    const r = await act(env, "tenant.set_legal_details", {}, body, anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    f.status(t.label("admin.branding.legal.saved"));
  }, f.failed);
  return card({ id: "legal-details", titleId: "legal-details-heading", title: t.label("admin.branding.legal.heading"), body: [
    h("p", {}, [t.label("admin.branding.legal.intro")]),
    h("p", {}, [t.label("admin.branding.legal.empty")]),
    form,
  ] });
}
