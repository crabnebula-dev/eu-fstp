// One table of every `/app/` page, and what a page gets when it shows
// (ADR-014; SA-09).
//
// Each feature exports its routes with the function that shows the page.
// The shell joins them into one `PageTable`: one router over every
// pattern, so `createRouter` refuses two pages that could match the same
// path wherever they are declared, and a path reaches exactly one page.
//
// A page gets a `PageContext`. Its `signal` aborts as soon as the person
// moves to another page, so a page whose reads answer late can stop
// instead of drawing over the page that replaced it.

import { createRouter, type RouteDef } from "./router.js";

/** What a page gets when it shows. */
export interface PageContext {
  /** The decoded parameters its route's checks accepted. */
  readonly params: Readonly<Record<string, string>>;
  /** The path the person opened. */
  readonly path: string;
  /** Aborts once the person leaves the page. */
  readonly signal: AbortSignal;
}

/** One page: its route and the function that shows it. */
export interface PageEntry extends RouteDef {
  /**
   * Shows the page in the shell. It may answer `false` when the page
   * turns out not to exist after all (a feature that matches again
   * internally), and the shell then shows the not-found page.
   */
  readonly show: (ctx: PageContext) => void | boolean | Promise<void | boolean>;
}

/** A matched page and its parameters. */
export interface PageMatch {
  readonly page: PageEntry;
  readonly params: Readonly<Record<string, string>>;
}

/** The pages of the shell, behind one router. */
export interface PageTable {
  /** The one page `path` names, or null. It never throws. */
  match(path: string): PageMatch | null;
  /** Every route, in table order. */
  readonly routes: readonly RouteDef[];
}

/**
 * Builds the table. It throws `RouterError` as `createRouter` does: for a
 * duplicate name, a malformed pattern, a parameter without a check, and
 * two pages that can match the same path.
 */
export function createPageTable(pages: readonly PageEntry[]): PageTable {
  const routes = pages.map((p): RouteDef => ({ name: p.name, pattern: p.pattern, segments: p.segments }));
  const router = createRouter(routes);
  const byName = new Map<string, PageEntry>();
  for (const p of pages) byName.set(p.name, p);
  return Object.freeze({
    routes: Object.freeze(routes),
    match(path: string): PageMatch | null {
      const m = router.match(path);
      if (m === null) return null;
      const page = byName.get(m.name);
      return page === undefined ? null : Object.freeze({ page, params: m.params });
    },
  });
}

/**
 * Runs the pages one after another and hands each its own signal: a new
 * `begin` aborts the signal of the page before it.
 */
export function createPageSignals(): { begin(): AbortSignal } {
  let current: AbortController | null = null;
  return {
    begin(): AbortSignal {
      current?.abort();
      current = new AbortController();
      return current.signal;
    },
  };
}
