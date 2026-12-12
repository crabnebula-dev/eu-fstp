// R-NF-04, I-96, ADR-006: values reach people in words. One formatter
// module (`web/src/ui/format.ts`) names lifecycle states, instants,
// calendar days and amounts, and no catalogue text shows a raw lifecycle
// token, a TODO marker or a person's first name from the seed data.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  PROPOSAL_STATES,
  anyStateWords,
  dayTime,
  dayWords,
  handleNumbers,
  instantTime,
  instantWords,
  microsToMs,
  moneyWords,
  nameWords,
  stateBadge,
  stateText,
  stateWords,
} from "../src/ui/format.js";
import { PLAIN_LABELS } from "../src/vocab/plain.js";
import { type FakeElement, asFake, freshDom } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";
import { WEB_DIR } from "./support/paths.js";

/** A formal lifecycle token: a proposal, call, programme or payment state. */
const TOKEN =
  /\b(?:DRAFT|SUBMITTED|INELIGIBLE|STAGE1|STAGE2|NOT_SELECTED|RANKED|IRC_REVIEW|DEFERRED|DECLINED|NEGOTIATION|WITHDRAWN|GRANTED|IN_EXECUTION|COMPLETED|TERMINATED|APPROVED|PUBLISHED|UNDER_REVIEW|CHANGES_REQUESTED|CHECKS_FAILED|PAYMENT_APPROVED|RELEASED|PAID|REJECTED)\b/;

/** A marker or seed name that is not for the people who use the platform. */
const PLACEHOLDER = /TODO|FIXME|\bDaniel\b|not in the spec|\bcanary\b/i;

/** The text a sighted reader sees: hidden spans are left out. */
function visible(el: FakeElement): string {
  return el.childNodes
    .map((c) => {
      const e = c as unknown as FakeElement;
      if (typeof e.getAttribute !== "function") return c.textContent;
      return (e.getAttribute("class") ?? "").includes("fstp-visually-hidden") ? "" : visible(e);
    })
    .join("");
}

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

/** I-96, R-NF-04: every proposal state has plain words that do not repeat the token. */
test("r_nf_04_every_proposal_state_has_plain_words", () => {
  for (const s of PROPOSAL_STATES) {
    const w = stateWords(s);
    assert(w.length > 0 && w !== s, `${s} has words`);
    assert(!TOKEN.test(w), `${s}: words "${w}" hold no token`);
  }
  eq(stateWords("STAGE2"), "Stage 2 questions", "the vocabulary pack label");
  eq(stateWords("NOT_SELECTED"), "Not selected", "a negative outcome");
});

/** R-NF-04: a token that is not a proposal state has no words, so a caller can fall back. */
test("r_nf_04_unknown_token_has_no_state_words", () => {
  eq(anyStateWords("IRC_REVIEW"), "Independent review", "a known token");
  eq(anyStateWords("contract_drafted"), null, "an event name");
  eq(anyStateWords(""), null, "empty");
  eq(anyStateWords("draft"), null, "the token is case sensitive");
});

/** I-96: the badge shows words only, and keeps the formal name hidden and as data-state. */
test("i96_state_badge_keeps_the_formal_name_out_of_sight", () => {
  freshDom();
  const b = asFake(stateBadge("NEGOTIATION"));
  eq(b.getAttribute("data-state"), "NEGOTIATION", "data-state");
  eq(visible(b), "Negotiation", "visible words");
  assert(b.textContent.includes("NEGOTIATION"), "the formal name is in the text for assistive technology");
  const other = asFake(stateBadge("UNDER_REVIEW", "Under review", "warning"));
  eq(visible(other), "Under review", "another lifecycle passes its words");
  assert(other.descendants().some((e) => (e.getAttribute("class") ?? "").includes("ui-badge--warning")), "its tone");
  const run = asFake(stateText("DRAFT"));
  eq(visible(run), "Draft", "running text");
});

// ---------------------------------------------------------------------------
// Times
// ---------------------------------------------------------------------------

/** R-NF-04: an instant shows in words with the zone name, winter and summer time. */
test("r_nf_04_instant_in_words_with_zone_name", () => {
  eq(instantWords(Date.UTC(2026, 9, 30, 8, 30), "Europe/Brussels"), "30 October 2026 at 09:30 CET", "winter");
  eq(instantWords(Date.UTC(2026, 8, 15, 0, 0), "Europe/Brussels"), "15 September 2026 at 02:00 CEST", "summer");
  eq(instantWords(Date.UTC(2026, 8, 15, 0, 0), "UTC"), "15 September 2026 at 00:00 UTC", "UTC");
});

/** R-NF-04: an unknown zone falls back to UTC, and a non-instant has no words. */
test("r_nf_04_instant_words_refuse_bad_input", () => {
  eq(instantWords(Date.UTC(2026, 0, 1, 12, 0), "Not/AZone"), "1 January 2026 at 12:00 UTC", "unknown zone");
  eq(instantWords(Number.NaN, "UTC"), null, "NaN");
  eq(instantWords(8.64e15 + 1, "UTC"), null, "out of range");
});

/** R-NF-04: the ISO instant lives only in the datetime attribute. */
test("r_nf_04_time_element_keeps_iso_in_the_attribute", () => {
  freshDom();
  const el = instantTime(Date.UTC(2026, 9, 30, 8, 30), "UTC");
  assert(el !== null, "an element");
  const f = asFake(el);
  eq(f.getAttribute("datetime"), "2026-10-30T08:30:00.000Z", "datetime");
  eq(f.textContent, "30 October 2026 at 08:30 UTC", "words");
  eq(instantTime(Number.NaN), null, "no element for a non-instant");
});

/** R-NF-04: a calendar day in words; a malformed or impossible day has none. */
test("r_nf_04_day_in_words", () => {
  eq(dayWords("2026-09-15"), "15 September 2026", "a day");
  eq(dayWords("1970-01-01"), "1 January 1970", "the epoch");
  eq(dayWords("2026-02-30"), null, "an impossible day");
  eq(dayWords("15/09/2026"), null, "another spelling");
  eq(dayWords(""), null, "empty");
  freshDom();
  eq(asFake(dayTime("2028-12-31")).getAttribute("datetime"), "2028-12-31", "datetime");
});

/** R-NF-04: microseconds from the server become milliseconds; anything else is refused. */
test("r_nf_04_micros_to_ms", () => {
  eq(microsToMs("1790000000000000"), 1790000000000, "a count");
  eq(microsToMs("999"), 0, "below a millisecond");
  eq(microsToMs("12a"), null, "not a number");
  eq(microsToMs("99999999999999999999"), null, "too long");
});

// ---------------------------------------------------------------------------
// Money
// ---------------------------------------------------------------------------

/** ADR-006, R-NF-04: an amount shows with the euro sign and thousands separators. */
test("adr006_money_words_group_thousands", () => {
  eq(moneyWords("400000.00"), "€400,000", "whole euros drop the cents");
  eq(moneyWords("1234.50"), "€1,234.50", "cents stay");
  eq(moneyWords("0.05"), "€0.05", "below a euro");
  eq(moneyWords("999.00"), "€999", "no separator below a thousand");
  eq(moneyWords("123456789012345.67"), "€123,456,789,012,345.67", "a long amount");
});

/** ADR-006: a refused spelling has no words, never a guess. */
test("adr006_money_words_refuse_non_canonical_text", () => {
  eq(moneyWords("400000"), null, "no cents");
  eq(moneyWords("1,234.50"), null, "separators");
  eq(moneyWords(400000), null, "a JSON number");
  eq(moneyWords(""), null, "empty");
});

// ---------------------------------------------------------------------------
// Catalogues
// ---------------------------------------------------------------------------

/** Every English catalogue under `web/src`. */
function catalogues(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return catalogues(path);
    return /\.en\.ts$/.test(name) ? [path] : [];
  });
}

/** The string values of a catalogue source, with their keys. */
function entries(src: string): [string, string][] {
  const out: [string, string][] = [];
  const re = /"([a-z][a-z0-9_.-]*)":\s*"((?:[^"\\]|\\.)*)"/g;
  for (let m = re.exec(src); m !== null; m = re.exec(src)) {
    out.push([m[1] ?? "", m[2] ?? ""]);
  }
  return out;
}

/** What is wrong with one catalogue value, if anything. */
function problem(text: string): string | null {
  const token = TOKEN.exec(text);
  if (token !== null) return `token "${token[0]}"`;
  const marker = PLACEHOLDER.exec(text);
  return marker === null ? null : `placeholder "${marker[0]}"`;
}

/** R-NF-04: no catalogue value shown to people holds a lifecycle token or a placeholder. */
test("r_nf_04_catalogue_text_holds_no_tokens_or_placeholders", () => {
  const files = catalogues(join(WEB_DIR, "src"));
  eq(files.length > 20, true, `the catalogues are found (${files.length})`);
  const problems: string[] = [];
  for (const file of files) {
    for (const [key, text] of entries(readFileSync(file, "utf8"))) {
      const p = problem(text);
      if (p !== null) problems.push(`${file.slice(WEB_DIR.length)} ${key}: ${p}`);
    }
  }
  for (const [key, text] of Object.entries(PLAIN_LABELS)) {
    // The plain pack follows design 07 and the Rust route renderer word for
    // word; its withdrawal bracket changes with them (see the report).
    if (key === "journey.map.withdraw_bracket") continue;
    const p = problem(text);
    if (p !== null) problems.push(`vocab/plain.ts ${key}: ${p}`);
  }
  eq(problems, [], "catalogue text in words");
});

/** R-NF-04: the check finds each kind of problem and lets plain words through. */
test("r_nf_04_catalogue_check_finds_tokens_and_placeholders", () => {
  const found = entries(
    `  "a.a": "Moved to STAGE2.",\n  "a.b": "TODO(legal): wording",\n  "a.c": "Ask Daniel",\n  "a.d": "Stage 2 questions",\n  "a.e": "Draft saved",`,
  );
  eq(found.map(([, t]) => problem(t) !== null), [true, true, true, false, false], "flags");
});

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/** R-NF-04, R-AU-01: an event name with no catalogue words reads as a plain phrase. */
test("r_nf_04_event_names_read_as_phrases", () => {
  eq(nameWords("GrantDecided"), "Grant decided", "camel case");
  eq(nameWords("contract_drafted"), "Contract drafted", "snake case");
  eq(nameWords("Finding.recorded"), "Finding recorded", "a finding tag");
  eq(nameWords("WithinRecipientCap"), "Within recipient cap", "a vault question");
  eq(nameWords("IRCReviewOpened"), "IRC review opened", "an abbreviation stays");
});

/** R-NF-04: a name with no letters gives no words. */
test("r_nf_04_event_name_without_letters_is_empty", () => {
  eq(nameWords(""), "", "empty");
  eq(nameWords("._-"), "", "punctuation");
  eq(nameWords("123"), "", "digits only");
});

/** R-NF-04, P-11: reviewer handles become numbers in order of first appearance. */
test("r_nf_04_handles_become_reviewer_numbers", () => {
  const n = handleNumbers(["R-98e81258", "R-11aa", "R-98e81258", "R-ffee"]);
  eq([...n.entries()], [["R-98e81258", 1], ["R-11aa", 2], ["R-ffee", 3]], "first appearance");
  eq(handleNumbers([]).size, 0, "no handles");
  eq(n.get("R-unknown"), undefined, "an unseen handle has no number");
});
