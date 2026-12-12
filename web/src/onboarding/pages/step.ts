// Each step saves against the tenant revision and advances after validation.
import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { labelOr, t } from "../i18n.js";
import {
  CHANNELS_VALUES,
  accountSet,
  type AdminRow,
  type OnboardingStep,
  type StepView,
} from "../model.js";
import { adminLabel, verificationLabel } from "./common.js";
import { textArea, textField } from "../../ui/form.js";

/** The text of a save outcome code. */
export function outcomeText(code: string): Label {
  return labelOr(`onboarding.outcome.${code}`, () => t.label("onboarding.outcome.unnamed"));
}

/** A labelled text control. */
export function textControl(name: string, label: Label, value: unknown, attrs: Readonly<Record<string, string | boolean>> = {}): HTMLElement {
  return textField({ id: `ob.${name}`, name, label, extra: attrs, ...(typeof value === "string" ? { value } : {}) }).root;
}

/** A fieldset of radios or checkboxes named `name`, one per option. */
function choices(
  kind: "radio" | "checkbox",
  name: string,
  legend: Label,
  options: readonly (readonly [string, Label, Label?])[],
  chosen: ReadonlySet<string>,
): HTMLElement {
  const items = options.map(([value, text, hint]) => {
    const id = `ob.${name}.${value}`;
    return h("div", { class: "fstp-check" }, [
      h("input", { id, type: kind, name, value, checked: chosen.has(value), ...(hint ? { "aria-describedby": id + ".hint" } : {}) }),
      h("div", {}, [h("label", { for: id }, [text]), ...(hint ? [h("small", { id: id + ".hint" }, [hint])] : [])]),
    ]);
  });
  return h("fieldset", { class: "fstp-group" }, [h("legend", {}, [legend]), ...items]);
}

/** The values of the controls named `name` in `form` that are checked. */
function checked(form: HTMLElement, name: string): string[] {
  const out: string[] = [];
  for (const el of Array.from(form.querySelectorAll("input"))) {
    if (el instanceof HTMLInputElement && el.name === name && el.checked) out.push(el.value);
  }
  return out;
}

/** The value of the control named `name` in `form`, or "". */
function valueOf(form: HTMLElement, name: string): string {
  for (const el of Array.from(form.querySelectorAll("input,textarea"))) {
    if ((el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) && el.name === name) return el.value;
  }
  return "";
}

/** An agreement version as the codec takes it (`take_u32`): a canonical decimal string, or null. */
export function agreementVersion(x: unknown): string | null {
  const s = typeof x === "number" && Number.isSafeInteger(x) && x >= 0 ? String(x) : x;
  return typeof s === "string" && /^(0|[1-9][0-9]{0,9})$/.test(s) && BigInt(s) <= 4_294_967_295n ? s : null;
}

function strings(v: unknown): Set<string> {
  return new Set(Array.isArray(v) ? (v as unknown[]).filter((x): x is string => typeof x === "string") : []);
}

/** The controls of `step`, showing `values`. */
export function controls(step: OnboardingStep, view: StepView, admins: readonly AdminRow[]): HTMLElement[] {
  const v = view.values ?? {};
  switch (step) {
    case "organisation":
      return [
        textControl("data_protection_contact", t.label("onboarding.organisation.contact"), v["data_protection_contact"], { "aria-describedby": "contact-hint" }),
        h("p", { id: "contact-hint", class: "fstp-hint" }, [t.label("onboarding.organisation.hint")]),
        admins.length === 0
          ? h("p", {}, [t.label("onboarding.organisation.no_admins")])
          : choices(
              "checkbox",
              "signatories",
              t.label("onboarding.organisation.signatories"),
              admins.map((a) => [a.account, adminLabel(a.account, admins), verificationLabel(a)] as const),
              strings(v["signatories"]),
            ),
      ];
    case "agreements": {
      // The versions the control plane recorded, which are the versions a save sends.
      const shown = view.accepted ?? {};
      return [h("dl", { class: "agreement-list" }, ["saas_terms", "dpa", "sub_processors"].map((key) => {
        const version = agreementVersion(shown[key]);
        return h("div", {}, [
          h("dt", {}, [t.label(`onboarding.agreements.${key}`)]),
          h("dd", {}, [version === null ? t.label("onboarding.agreements.none") : t.label("onboarding.agreements.version", { version })]),
        ]);
      }))];
    }
    case "branding":
      return [h("p", { class: "setup-fact" }, [t.label("onboarding.branding.fact")])];
    case "domains_and_email":
      return [
        textControl("sending_domain", t.label("onboarding.domains.sending_domain"), v["sending_domain"], {
          autocomplete: "off",
          spellcheck: "false",
        }),
        h("p", { class: "fstp-hint" }, [t.label("onboarding.domains.hint")]),
      ];
    case "identity":
      return [h("p", { class: "setup-fact" }, [t.label("onboarding.identity.method")])];
    case "inference": {
      const fallbacks = textArea({
        id: "ob.fallbacks",
        name: "fallbacks",
        label: t.label("onboarding.inference.fallbacks"),
        rows: 3,
        value: [...strings(v["fallbacks"])].join("\n"),
      });
      fallbacks.control.setAttribute("spellcheck", "false");
      return [
        h("p", { class: "fstp-hint" }, [t.label("onboarding.inference.hint")]),
        textControl("provider", t.label("onboarding.inference.provider"), v["provider"], { spellcheck: "false" }),
        textControl("primary", t.label("onboarding.inference.primary"), v["primary"], { spellcheck: "false" }),
        h("details", { open: strings(v["fallbacks"]).size > 0 }, [
          h("summary", {}, [t.label("onboarding.inference.advanced")]),
          fallbacks.root,
        ]),
      ];
    }
    case "payments":
      return [h("p", { class: "setup-fact" }, [t.label("onboarding.payments.fact")])];
    case "channels":
      return [h("p", { id: "ob-channels-email", class: "setup-fact" }, [t.label("onboarding.channels.email")])];
    case "administrators":
      return [h("p", {}, [t.label("onboarding.administrators.review")])];
  }
}

/** The values a step sends, or the reason the page sends nothing. */
type Values = { readonly ok: Record<string, unknown> } | { readonly problem: Label };

/**
 * The values of `step` as the form holds them, in the `fstp-tenant` codec
 * form. Every set goes out strictly ascending, as the codec requires
 * (`take_name_set`, `take_accounts`). Agreements sends only the versions
 * the control plane recorded as accepted, never a version of its own.
 */
export function values(step: OnboardingStep, form: HTMLElement, view: StepView, admins: readonly AdminRow[]): Values {
  const invalid: Values = { problem: t.label("onboarding.values_invalid") };
  switch (step) {
    case "organisation": {
      const signatories = accountSet(checked(form, "signatories"));
      if (signatories === null) return invalid;
      return { ok: { data_protection_contact: valueOf(form, "data_protection_contact"), signatories } };
    }
    case "agreements": {
      const a = view.accepted;
      const dpa = agreementVersion(a?.["dpa"]);
      const saas = agreementVersion(a?.["saas_terms"]);
      const sub = agreementVersion(a?.["sub_processors"]);
      if (dpa === null || saas === null || sub === null) return { problem: t.label("onboarding.agreements.not_recorded") };
      return { ok: { dpa, saas_terms: saas, sub_processors: sub } };
    }
    case "branding":
      return { ok: { package: "default" } };
    case "domains_and_email":
      return { ok: { sending_domain: valueOf(form, "sending_domain").trim() } };
    case "identity":
      return { ok: { p18: ["document_upload"], p45: "tenant_registration" } };
    case "inference":
      // The fallbacks are an ordered list, not a set: the order is the person's.
      return {
        ok: {
          fallbacks: valueOf(form, "fallbacks")
            .split("\n")
            .map((x) => x.trim())
            .filter((x) => x !== ""),
          primary: valueOf(form, "primary").trim(),
          provider: valueOf(form, "provider").trim(),
        },
      };
    case "payments":
      return { ok: { bank_interface: "not_connected" } };
    case "channels":
      // P-32, B-03, B-05: no Matrix or WhatsApp value goes out, whatever
      // the disabled fields or the server hold.
      return { ok: { ...CHANNELS_VALUES } };
    case "administrators": {
      const set = accountSet(admins.map((a) => a.account));
      return set === null ? invalid : { ok: { admins: set } };
    }
  }
}
