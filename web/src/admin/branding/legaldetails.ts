/** The longest value, in bytes, as `fstp_brand::legal::MAX_LEGAL_BYTES`. */
export const MAX_LEGAL_BYTES = 300;

/** The path of the set legal details, as JSON (ADR-037). */
export const LEGAL_DETAILS_PATH = "/legal/details";

/** The field keys, in form order, as `fstp_brand::legal::LegalField::KEYS`. */
export const LEGAL_KEYS: readonly string[] = Object.freeze([
  "legal_name",
  "address",
  "registered_address",
  "privacy_contact",
  "dpo_name",
  "dpo_contact",
  "supervisory_authority",
  "accessibility_contact",
  "accessibility_response_time",
  "company_number",
  "vat_number",
  "transparency_register",
]);

/** Whether `s` may be a set value: 1 to 300 bytes, no control character, no angle bracket (I-68). `s` is trimmed. */
export function plainLegalValue(s: string): boolean {
  return s !== "" && new TextEncoder().encode(s).length <= MAX_LEGAL_BYTES && !/[\u0000-\u001f\u007f-\u009f<>]/.test(s);
}

/**
 * The request body of `tenant.set_legal_details`: every key, each value
 * trimmed, an empty string for an empty field. Null names the first key
 * whose value is not plain text.
 */
export function legalDetailsBody(values: Readonly<Record<string, string>>): { body: Record<string, string> | null; bad: string | null } {
  const body: Record<string, string> = {};
  for (const k of LEGAL_KEYS) {
    const v = (values[k] ?? "").trim();
    if (v !== "" && !plainLegalValue(v)) {
      return { body: null, bad: k };
    }
    body[k] = v;
  }
  return { body, bad: null };
}

/** Reads the set legal details, or an empty record when they cannot be read. */
export function decodeLegalDetails(x: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof x !== "object" || x === null || Array.isArray(x)) {
    return out;
  }
  for (const k of LEGAL_KEYS) {
    const v = (x as Record<string, unknown>)[k];
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}
