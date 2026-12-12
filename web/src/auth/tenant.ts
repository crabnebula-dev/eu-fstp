// The tenant's brand in every top bar: the `/app/` shell, the account
// page and the sign-in pages (ADR-030 section 2).
//
// A top bar shows the tenant's uploaded logo, or else the tenant's name
// in words, in place of the platform mark. The name comes from
// `GET /brand/funding`, which needs no session: its `defaults.name` is
// the organisation a tenant admin named for the funding cards. No other
// read gives the name to every role. Until it answers, or when it names
// nobody, the bar keeps the platform mark and name.

import { get, ok } from './api.js';
import { h } from './dom.js';

/** Where the name is read. */
const FUNDING_PATH = '/brand/funding';

/** The marker of the element that holds the brand's words. */
export const BRAND_NAME = 'data-brand-name';

/** The marker of the platform mark, which a tenant name or logo replaces. */
export const BRAND_MARK = 'data-brand-mark';

/** The longest name the bar shows; a longer one is not a display name. */
const MAX = 120;

/**
 * The tenant's name in a `/brand/funding` answer: `defaults.name`,
 * trimmed, or null when it is missing, empty, too long or holds a
 * control character.
 */
export function tenantNameOf(body: unknown): string | null {
  if (typeof body !== 'object' || body === null) return null;
  const defaults = (body as { defaults?: unknown }).defaults;
  if (typeof defaults !== 'object' || defaults === null) return null;
  const name = (defaults as { name?: unknown }).name;
  if (typeof name !== 'string') return null;
  const v = name.trim();
  // A control character, U+0000 to U+001F or U+007F, is never part of a name.
  const control = [...v].some((c) => {
    const n = c.codePointAt(0) ?? 0;
    return n < 0x20 || n === 0x7f;
  });
  return v === '' || v.length > MAX || control ? null : v;
}

let pending: Promise<string | null> | null = null;

/** The tenant's name, read once per page load. It never throws. */
export function tenantName(): Promise<string | null> {
  pending ??= get(FUNDING_PATH)
    .then((r) => (ok(r) ? tenantNameOf(r.body) : null))
    .catch(() => null);
  return pending;
}

/**
 * Writes `name` into every brand of the page and removes the platform
 * mark beside it. Null leaves the platform mark and name.
 */
export function fillBrand(root: ParentNode, name: string | null): void {
  if (name === null) return;
  for (const el of Array.from(root.querySelectorAll(`[${BRAND_NAME}]`))) el.textContent = name;
  for (const el of Array.from(root.querySelectorAll(`[${BRAND_MARK}]`))) el.remove();
}

/**
 * The inside of a top bar's brand on the account and sign-in pages: the
 * tenant's logo from the stable paths, which answer the current logo or
 * 404, else the tenant's name in words, else the platform mark and
 * `fallback`. An image that does not load is removed. Once one loads,
 * the mark goes and the name stays for assistive technology only.
 * `home` is the hidden suffix of a brand that links home, or null.
 */
export function tenantBrand(fallback: string, home: string | null): HTMLElement[] {
  const mark = h('span', { class: 'brand-mark', 'aria-hidden': 'true', [BRAND_MARK]: '' }, ['F']);
  const name = h('span', { [BRAND_NAME]: '' }, [fallback]);
  const images = (['light', 'dark'] as const).map((mode) => {
    const img = h('img', { class: ['brand-logo', `brand-logo--${mode}`].join(' '), src: `/brand/logo/${mode}`, alt: '' });
    img.addEventListener('error', () => img.remove());
    img.addEventListener('load', () => {
      mark.remove();
      name.className = 'sr-only';
    });
    return img;
  });
  void tenantName().then((n) => {
    if (n === null) return;
    name.textContent = n;
    mark.remove();
  });
  return [mark, ...images, name, ...(home === null ? [] : [h('span', { class: 'sr-only' }, [home])])];
}
