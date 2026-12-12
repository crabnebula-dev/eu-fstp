// R-NF-04: user text never shows internal code names or specification
// identifiers. Every English catalogue under `web/src` is read from disk,
// so the test needs no list of keys and catches a catalogue added later.
//
// - Studio code names ("Planning Studio", "Studio: Border rules") and the
//   "Spec name" line are design vocabulary, not words for the people who
//   build a programme.
// - Requirement, invariant, threat, rule, ADR and milestone ids (R-PG-01,
//   I-67, P-53, SoD-04, ADR-021, M4) belong in the code and the tests.
//   A page explains a rule in plain words instead.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { eq, test } from "./support/harness.js";
import { WEB_DIR } from "./support/paths.js";

/** The studio code names of `SPEC/12-journey-ui.md` section 8.2 and the design docs. */
const CODE_NAMES: readonly string[] = [
  "Planning Studio",
  "Spec name",
  "Studio:",
  "Surveying the territory",
  "Border rules",
  "Support and crew",
  "Charter seal",
  "seal ceremony",
];

/**
 * A specification id: R-XX-nn, I-nn, P-nn, H-nn, TH-nn, SA-nn, SoD-nn,
 * ADR-nnn or a milestone Mn. "SHA-256" names a hash function, not an id.
 */
const SPEC_ID = /\b(?:R-[A-Z]{2}-\d{2}|(?:I|P|H|TH|SA|O|B)-\d{2,3}|SoD-\d{2}|ADR-\d{3}|M\d{1,2})\b/;

/** Every `messages.en.ts` under `dir`. */
function catalogues(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return catalogues(path);
    return name === "messages.en.ts" ? [path] : [];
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

/** R-NF-04: no catalogue text names a studio code name or a specification id. */
test("r_nf_04_user_text_holds_no_code_names_or_spec_ids", () => {
  const files = catalogues(join(WEB_DIR, "src"));
  eq(files.length > 20, true, `the catalogues are found (${files.length})`);
  const problems: string[] = [];
  for (const file of files) {
    for (const [key, text] of entries(readFileSync(file, "utf8"))) {
      const name = CODE_NAMES.find((n) => text.includes(n));
      const id = SPEC_ID.exec(text.replace(/SHA-256/g, ""));
      if (name !== undefined) problems.push(`${file.slice(WEB_DIR.length + 1)} ${key}: code name "${name}"`);
      if (id !== null) problems.push(`${file.slice(WEB_DIR.length + 1)} ${key}: id "${id[0]}"`);
    }
  }
  eq(problems, [], "catalogue text in plain words");
});

/** R-NF-04: the check itself finds what it looks for. */
test("r_nf_04_code_name_check_finds_names_and_ids", () => {
  const found = entries(`  "a.b": "Studio: Border rules",\n  "a.c": "Rule I-67 applies.",\n  "a.d": "Hash (SHA-256)",`);
  eq(found.length, 3, "three entries read");
  eq(found.map(([, t]) => CODE_NAMES.some((n) => t.includes(n)) || SPEC_ID.test(t.replace(/SHA-256/g, ""))), [true, true, false], "flags");
});

/**
 * A catalogue text that takes a programme id as a value: a `{programme}`
 * or `{programme_id}` argument, or "programme {id}". A programme shows by
 * its saved name (`{name}`), so no page names it by its number.
 */
const PROGRAMME_ID_ARG = /\{programme(?:_id)?\}|programme \{id\}/i;

/** R-NF-04: no catalogue text, in any part of the app, shows a programme id. */
test("r_nf_04_no_catalogue_text_holds_a_programme_id", () => {
  const files = catalogues(join(WEB_DIR, "src"));
  eq(files.length > 20, true, `the catalogues are found (${files.length})`);
  const problems: string[] = [];
  for (const file of files) {
    for (const [key, text] of entries(readFileSync(file, "utf8"))) {
      if (PROGRAMME_ID_ARG.test(text)) problems.push(`${file.slice(WEB_DIR.length + 1)} ${key}: "${text}"`);
    }
  }
  eq(problems, [], "programmes by name");
});

/** R-NF-04: the programme id check finds each form, and lets a name or another id through. */
test("r_nf_04_programme_id_check_finds_each_form", () => {
  const found = entries(
    `  "a.a": "Team of programme {programme}",\n  "a.b": "Funder reports of Programme {id}",\n  "a.c": "Open {programme_id}",\n  "a.d": "Team of {name}",\n  "a.e": "Knock-out check of proposal {id}",`,
  );
  eq(found.map(([, t]) => PROGRAMME_ID_ARG.test(t)), [true, true, true, false, false], "flags");
});

/**
 * R-NF-04, SA-11: no onboarding text takes an account number or a
 * pseudonymous handle. People are named by display name, "You" or plain
 * words, so a page never shows "person-51600" or "Account 51600".
 */
test("r_nf_04_onboarding_text_takes_no_account_or_handle", () => {
  const file = catalogues(join(WEB_DIR, "src", "onboarding"))[0];
  eq(file !== undefined, true, "the onboarding catalogue is found");
  const problems = entries(readFileSync(file ?? "", "utf8"))
    .filter(([, text]) => /\{(?:account|handle|number)\}|\bAccount \{/.test(text))
    .map(([key, text]) => `${key}: ${text}`);
  eq(problems, [], "onboarding text with an account number or handle");
});
