// The published titles of the calls the caller's roles reach, for page
// titles such as "Ranking for <call>" (lane m4/site scope item 2).
//
// The shell reads `me.roles` once per document (`session.ts`) and puts
// the titles here. A page that names a call reads the title it has now,
// and follows the store, so its heading changes in place when the read
// answers. This module imports no operation table, so a page that never
// loads the shell reads no extra module. The state is plain frozen data
// in `core/store.ts`, in memory only.

import { createStore } from "../core/store.js";

const TITLES = createStore<Readonly<Record<string, string>>>({});

/** Records the titles of the caller's calls, from the caller's own `me.roles` (I-86). */
export function setCallTitles(titles: ReadonlyMap<string, string>): void {
  const next: Record<string, string> = {};
  for (const [call, title] of titles) {
    next[call] = title;
  }
  TITLES.update(() => next);
}

/** The published title of `call`, when the shell read it. */
export function callTitle(call: string): string | undefined {
  const t = TITLES.get();
  return Object.hasOwn(t, call) ? t[call] : undefined;
}

/** Calls `f` each time the titles change. Returns the function that stops it. */
export function followTitles(f: () => void): () => void {
  return TITLES.subscribe(() => f());
}

// The saved names of the caller's programmes (R-NF-04), from the same
// `me.roles` read. Null until the shell has read it; a read that fails
// gives an empty map, so a page never waits for ever.
const NAMES = createStore<Readonly<Record<string, string>> | null>(null);

/** Records the names of the caller's programmes, from `me.roles`. */
export function setProgrammeNames(names: ReadonlyMap<string, string>): void {
  const next: Record<string, string> = {};
  for (const [programme, name] of names) {
    next[programme] = name;
  }
  NAMES.update(() => next);
}

/**
 * The saved names of the caller's programmes, once the shell has read
 * them. A page names a programme by these, or in its own words when the
 * map has no name for it, and never by its number. A page outside the
 * shell, which never reads `me.roles`, gets an empty map after `waitMs`.
 */
export function programmeNames(waitMs = 4000): Promise<ReadonlyMap<string, string>> {
  const toMap = (r: Readonly<Record<string, string>>): ReadonlyMap<string, string> => new Map(Object.entries(r));
  const now = NAMES.get();
  if (now !== null) return Promise.resolve(toMap(now));
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      stop();
      resolve(new Map());
    }, waitMs);
    const stop = NAMES.subscribe(() => {
      const next = NAMES.get();
      if (next !== null) {
        clearTimeout(timer);
        stop();
        resolve(toMap(next));
      }
    });
  });
}
