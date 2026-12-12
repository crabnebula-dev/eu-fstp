// Usual values of an open token (R-PG-01). The programme spec keeps some
// policy values as free tokens, such as the call cadence. The editor
// offers their usual values in a select and keeps "Other" for any other
// token, so a stored value is never lost and the domain stays unchanged.

/**
 * The select value of "Other". It is no token: a token starts with a
 * lower-case letter, so it never equals a usual value.
 */
export const OTHER = "_other";

/** What the controls show for a stored value. */
export interface UsualChoice {
  /** The chosen option: a usual token, `OTHER`, or `""` for no value. */
  readonly choice: string;
  /** The text of "Other", or `""`. */
  readonly other: string;
}

/**
 * The choice that shows `value`: its option, or "Other" with the value
 * filled in. With no value, `preset` is chosen when it is an option.
 */
export function usualChoice(options: readonly string[], value: unknown, preset: string | null = null): UsualChoice {
  if (value === null || value === undefined || value === "") {
    return preset !== null && options.includes(preset) ? { choice: preset, other: "" } : { choice: "", other: "" };
  }
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return options.includes(text) ? { choice: text, other: "" } : { choice: OTHER, other: text };
}

/** The value the controls hold: the chosen token, the trimmed "Other" text, or null. */
export function usualValue(options: readonly string[], choice: string, other: string): string | null {
  if (choice === OTHER) {
    const text = other.trim();
    return text === "" ? null : text;
  }
  return options.includes(choice) ? choice : null;
}

/**
 * What a select of a closed list shows for a stored value: its option, or
 * the value kept read-only as "Other: <value>" when it is outside the list.
 */
export function closedChoice(options: readonly string[], value: unknown): { readonly choice: string; readonly kept: string | null } {
  if (value === null || value === undefined || value === "") return { choice: "", kept: null };
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return options.includes(text) ? { choice: text, kept: null } : { choice: text, kept: text };
}

/**
 * Whether `text` is a canonical percentage from 0.00 to 100.00 with two
 * decimals, as `fstp_money::Percent::parse` takes it.
 */
export function percentOk(text: string): boolean {
  const m = /^(0|[1-9][0-9]{0,2})\.([0-9]{2})$/.exec(text);
  if (m === null) return false;
  return Number(m[1]) * 100 + Number(m[2]) <= 10000;
}

/** The longest delay "After n days" takes, in days. */
export const MAX_DELAY_DAYS = 3650;

const AFTER = /^after_([1-9][0-9]{0,3})_days$/;

/**
 * A delay token: `now` (such as `immediate`), `after_<n>_days`, or any
 * other stored token, which is kept as it is.
 */
export type Delay =
  | { readonly kind: "unset" }
  | { readonly kind: "now" }
  | { readonly kind: "after"; readonly days: number }
  | { readonly kind: "other"; readonly token: string };

/** The delay a stored value holds. */
export function delayChoice(now: string, value: unknown): Delay {
  if (value === null || value === undefined || value === "") return { kind: "unset" };
  const text = typeof value === "string" ? value : JSON.stringify(value);
  if (text === now) return { kind: "now" };
  const m = AFTER.exec(text);
  const days = m === null ? NaN : Number(m[1]);
  if (Number.isSafeInteger(days) && days >= 1 && days <= MAX_DELAY_DAYS) return { kind: "after", days };
  return { kind: "other", token: text };
}

/**
 * The token of a delay choice: `now`, `after_<n>_days` for a whole number
 * of days from 1 to `MAX_DELAY_DAYS`, or the kept token. A bad number of
 * days gives "bad"; no choice gives null.
 */
export function delayValue(now: string, choice: string, days: string, kept: string): string | null | "bad" {
  switch (choice) {
    case "now":
      return now;
    case "after": {
      const text = days.trim();
      const n = /^[1-9][0-9]{0,3}$/.test(text) ? Number(text) : NaN;
      return Number.isSafeInteger(n) && n <= MAX_DELAY_DAYS ? `after_${n}_days` : "bad";
    }
    case "other":
      return kept === "" ? null : kept;
    default:
      return null;
  }
}
