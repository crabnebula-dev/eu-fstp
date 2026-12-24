// Where a person lands after an email step (ADR-040).
//
// The public call page links `/auth/login?next=/app/calls/<id>` and
// `/auth/signup?next=...`, so a person can return to the call they came from.
// A passkey sign-in follows `next` at once (`next.ts`). Registration and
// email-link sign-in take two visits: the email step, then the link from
// the email, which opens `/auth/signup#<token>` or `/auth/magic#<token>`
// with no query. The email step keeps the return path in local storage,
// in the same browser, and the link's page lands on it.
//
// The path is kept and followed only when it is a return path under the
// rules of `next.ts`. Every other value, and a link opened in another
// browser, lands on the home page. The stored value is removed when it is
// followed. One browser keeps one path: with two email steps open at once,
// the first to finish follows the later path, and the other lands on the
// home page.

import { HOME_PATH, isReturnPath, landingAfterSignIn } from './next.js';

/** The local storage key of the kept return path. */
export const RETURN_KEY = 'fstp.auth.next';

/**
 * Keeps the `next` member of `search` for the step after the email when
 * it is a return path other than the home page, and forgets any earlier
 * one otherwise.
 */
export function keepReturn(search: string): void {
  const next = landingAfterSignIn(search);
  try {
    if (next === HOME_PATH) {
      globalThis.localStorage.removeItem(RETURN_KEY);
    } else {
      globalThis.localStorage.setItem(RETURN_KEY, next);
    }
  } catch {
    // The write failed: an older path must not stand in for this one.
    try {
      globalThis.localStorage.removeItem(RETURN_KEY);
    } catch {
      // Storage off: nothing is kept, and the person lands on the home page.
    }
  }
}

/**
 * Puts the kept return path back in the query of an emailed link's page,
 * once its token has left the URL. The top bar then carries it on when
 * the person signs in or registers from there instead. The kept value
 * stays for [`takeReturn`].
 */
export function restoreReturn(): void {
  let kept: string | null = null;
  try {
    kept = globalThis.localStorage.getItem(RETURN_KEY);
  } catch {
    // Storage off: there is no path to restore.
  }
  if (isReturnPath(kept)) {
    history.replaceState(null, '', withReturn(location.pathname, `?next=${encodeURIComponent(kept)}`));
  }
}

/**
 * The page to open after the email link on a cell whose landing is
 * `home`: the kept return path when it still is one, else `home`. The
 * kept value is removed either way.
 */
export function takeReturn(home: string): string {
  let kept: string | null = null;
  try {
    kept = globalThis.localStorage.getItem(RETURN_KEY);
    globalThis.localStorage.removeItem(RETURN_KEY);
  } catch {
    kept = null;
  }
  if (!isReturnPath(kept)) {
    return home;
  }
  return landingAfterSignIn(`?next=${encodeURIComponent(kept)}`, home);
}

/**
 * The auth page `page` carrying on the `next` member of `search`, so a
 * link between the auth pages keeps the return path. Only a return path
 * other than the home page is carried, encoded as one query value.
 */
export function withReturn(page: string, search: string): string {
  const next = landingAfterSignIn(search);
  return next === HOME_PATH ? page : `${page}?next=${encodeURIComponent(next)}`;
}
