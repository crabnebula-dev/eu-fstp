// Values in words (R-NF-04, ADR-014): one place that turns a lifecycle
// state, an instant, a calendar day or an amount into what a page shows.
//
// - A state shows its plain label from the vocabulary pack. The formal
//   name stays as visually hidden text and as `data-state`, so the legal
//   state is never ambiguous to assistive technology (I-96) and nobody
//   reads "Draft (DRAFT)".
// - An instant shows as "30 October 2026 at 09:30 CET", with the name of
//   its time zone. The ISO form lives only in the `datetime` attribute.
// - An amount shows as "€400,000" or "€1,234.50". The browser never
//   computes money (ADR-006): the canonical text is regrouped, not parsed
//   to a number.

import { VISUALLY_HIDDEN_CLASS } from "../core/a11y.js";
import { h } from "../core/dom.js";
import { parseAmount } from "../core/money.js";
import { PLAIN_LABELS } from "../vocab/plain.js";
import { badge } from "./feedback.js";
import type { Tone } from "./types.js";

/** The formal states of the proposal state machine, in route order. */
export const PROPOSAL_STATES = Object.freeze([
  "DRAFT",
  "SUBMITTED",
  "INELIGIBLE",
  "STAGE1",
  "NOT_SELECTED",
  "STAGE2",
  "RANKED",
  "IRC_REVIEW",
  "DEFERRED",
  "DECLINED",
  "NEGOTIATION",
  "WITHDRAWN",
  "GRANTED",
  "IN_EXECUTION",
  "COMPLETED",
  "TERMINATED",
] as const);

/** A formal proposal state. */
export type ProposalState = (typeof PROPOSAL_STATES)[number];

const PROPOSAL_SET: ReadonlySet<string> = new Set(PROPOSAL_STATES);

/** Whether `v` is a formal proposal state. */
export function isProposalState(v: unknown): v is ProposalState {
  return typeof v === "string" && PROPOSAL_SET.has(v);
}

/**
 * The plain words of proposal state `s`: the `journey.node.*` label of the
 * vocabulary pack, so every page names a state the way the progress map
 * does and a tenant's terminology reaches all of them.
 */
export function stateWords(s: ProposalState): string {
  return PLAIN_LABELS[`journey.node.${s.toLowerCase()}`] ?? s;
}

/**
 * The plain words of a lifecycle token that may be a proposal state, or
 * `null` when `token` is not one. For a token from the server that a page
 * does not type, such as a `from` or `to` of an audit entry.
 */
export function anyStateWords(token: string): string | null {
  return isProposalState(token) ? stateWords(token) : null;
}

/**
 * The formal state name as visually hidden text, for assistive technology
 * only (I-96), in the form the grant pages and the progress map use:
 * " (DRAFT)" after the words.
 */
export function formalName(formal: string): HTMLElement {
  return h("span", { class: `state-name ${VISUALLY_HIDDEN_CLASS}` }, [` (${formal})`]);
}

/** The tone of a proposal state badge. */
export function stateTone(s: ProposalState): Tone {
  switch (s) {
    case "GRANTED":
    case "IN_EXECUTION":
    case "COMPLETED":
      return "success";
    case "INELIGIBLE":
    case "NOT_SELECTED":
    case "DECLINED":
    case "WITHDRAWN":
    case "TERMINATED":
      return "neutral";
    case "DRAFT":
    case "SUBMITTED":
    case "STAGE1":
    case "STAGE2":
    case "RANKED":
    case "IRC_REVIEW":
    case "DEFERRED":
    case "NEGOTIATION":
      return "info";
    default: {
      const never: never = s;
      throw new Error(`unknown state ${String(never)}`);
    }
  }
}

/**
 * A badge for a state in words, with its formal name kept for assistive
 * technology and as `data-state` (I-96). `words` defaults to the plain
 * label of a proposal state; another lifecycle passes its own words.
 */
export function stateBadge(formal: ProposalState): HTMLElement;
export function stateBadge(formal: string, words: string, tone?: Tone): HTMLElement;
export function stateBadge(formal: string, words?: string, tone?: Tone): HTMLElement {
  const proposal = isProposalState(formal) ? formal : null;
  const shown = words ?? (proposal === null ? formal : stateWords(proposal));
  const t = tone ?? (proposal === null ? "info" : stateTone(proposal));
  return h("span", { class: "state-chip", "data-state": formal }, [badge({ tone: t, text: shown }), formalName(formal)]);
}

/** Plain words followed by the hidden formal name, for running text. */
export function stateText(formal: ProposalState): HTMLElement {
  return h("span", { class: "state-text", "data-state": formal }, [stateWords(formal), formalName(formal)]);
}

// ---------------------------------------------------------------------------
// Times
// ---------------------------------------------------------------------------

/** The locale of every shown date. The catalogues are British English. */
const LOCALE = "en-GB";

/** The IANA zone of this browser, or UTC when it names none. */
export function viewerZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

function zoneOrUtc(zone: string): string {
  try {
    new Intl.DateTimeFormat(LOCALE, { timeZone: zone });
    return zone;
  } catch {
    return "UTC";
  }
}

/**
 * An instant in words with its zone name, such as
 * "30 October 2026 at 09:30 CET". `ms` is milliseconds since the epoch.
 * `zone` is an IANA zone and defaults to the viewer's; a zone the browser
 * does not know is shown in UTC. `null` when `ms` is not a real instant.
 */
export function instantWords(ms: number, zone: string = viewerZone()): string | null {
  const d = new Date(ms);
  if (!Number.isFinite(d.getTime())) return null;
  const tz = zoneOrUtc(zone);
  const parts = new Intl.DateTimeFormat(LOCALE, {
    day: "numeric",
    month: "long",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZoneName: "short",
    timeZone: tz,
  }).formatToParts(d);
  const get = (type: Intl.DateTimeFormatPartTypes): string => parts.find((p) => p.type === type)?.value ?? "";
  return `${get("day")} ${get("month")} ${get("year")} at ${get("hour")}:${get("minute")} ${get("timeZoneName")}`;
}

/** A calendar day in words, such as "15 September 2026". `null` when `day` is not `YYYY-MM-DD`. */
export function dayWords(day: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (m === null) return null;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (!Number.isFinite(d.getTime()) || d.toISOString().slice(0, 10) !== day) return null;
  return new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" }).format(d);
}

/** Milliseconds of a decimal microsecond count, or `null` when it is not one. */
export function microsToMs(micros: string): number | null {
  if (!/^-?\d{1,19}$/.test(micros)) return null;
  const ms = Number(BigInt(micros) / 1000n);
  return Number.isSafeInteger(ms) ? ms : null;
}

/**
 * A `time` element for an instant: words with the zone name, and the
 * RFC 3339 instant in UTC as `datetime`. `null` when `ms` is not real.
 */
export function instantTime(ms: number, zone: string = viewerZone()): HTMLElement | null {
  const words = instantWords(ms, zone);
  if (words === null) return null;
  return h("time", { datetime: new Date(ms).toISOString() }, [words]);
}

/** A `time` element for a calendar day. `null` when `day` is not `YYYY-MM-DD`. */
export function dayTime(day: string): HTMLElement | null {
  const words = dayWords(day);
  return words === null ? null : h("time", { datetime: day }, [words]);
}

// ---------------------------------------------------------------------------
// Money
// ---------------------------------------------------------------------------

/**
 * A canonical EUR amount (ADR-006) in words, such as "€400,000" or
 * "€1,234.50". Whole euros drop the cents. `null` when `text` is not a
 * canonical amount, so a page never shows a refused value as money.
 */
export function moneyWords(text: unknown): string | null {
  const r = parseAmount(text, "EUR");
  if (!r.ok) return null;
  const [whole = "0", cents = "00"] = r.amount.text.split(".");
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return cents === "00" ? `€${grouped}` : `€${grouped}.${cents}`;
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/**
 * A record or event name from the server as a plain phrase, for a name a
 * catalogue has no words for yet: "GrantDecided" and "grant_decided"
 * become "Grant decided", "Finding.recorded" becomes "Finding recorded".
 * Only the first word keeps a capital. Empty when `name` holds no letter.
 */
export function nameWords(name: string): string {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2")
    .split(/[\s._:-]+/)
    .filter((w) => /[A-Za-z]/.test(w))
    .map((w) => (/^[A-Z0-9]+$/.test(w) && w.length > 1 ? w : w.toLowerCase()));
  const [first, ...rest] = words;
  if (first === undefined) return "";
  return [first.charAt(0).toUpperCase() + first.slice(1), ...rest].join(" ");
}

/**
 * The number of each pseudonymous handle, from 1, in order of first
 * appearance: a page says "reviewer 2" and never shows the handle (P-11
 * keeps reviewers anonymous; R-NF-04 keeps raw tokens out of the text).
 */
export function handleNumbers(handles: readonly string[]): ReadonlyMap<string, number> {
  const out = new Map<string, number>();
  for (const handle of handles) {
    if (!out.has(handle)) out.set(handle, out.size + 1);
  }
  return out;
}
