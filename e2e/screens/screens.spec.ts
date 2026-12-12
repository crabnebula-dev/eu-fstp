/**
 * Page pictures and page checks for review (ADR-014).
 * `tools/screens/run.sh` runs this project once on the base tree and
 * once on the pull request's tree, against `fstp-e2e-cell` with its demo
 * sign-in, and compares the pictures.
 *
 * For each page of `pages.ts` in three views (light, dark, 390 px wide):
 * - adr014_screen_<name> saves a full-page picture to
 *   `$FSTP_SCREENS_OUT/<name>.<view>.png`;
 * - with `FSTP_SCREENS_CHECK=1` it also fails when the page logs an
 *   error, throws, breaks the CSP or Trusted Types, has no `h1` or an
 *   empty `main`, scrolls sideways at phone width, holds a duplicate id,
 *   or holds a control without a name or an image without `alt`.
 *
 * - with `FSTP_SCREENS_VIDEO=1` it also records a short clip of the
 *   light view, the page loading and then scrolling to its end, to
 *   `$FSTP_SCREENS_OUT/<name>.webm`.
 *
 * The problems of every page are also written to
 * `$FSTP_SCREENS_OUT/problems.jsonl`, so the report in the job summary
 * can list them. Every person and value is synthetic.
 */

import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { test } from '../playwright.config';
import { FrontDoor, suiteCell } from '../site/contract';
import { SCREENS, type Screen } from './pages';

// A picture run moves through many pages; each step still fails within half a minute.
test.use({ navigationTimeout: 30_000, actionTimeout: 30_000 });
// One page that fails its checks still lets the others be photographed.
test.describe.configure({ mode: 'default', timeout: 180_000 });

const OUT = process.env['FSTP_SCREENS_OUT'] ?? join(process.cwd(), 'test-results', 'screens');
const CHECK = process.env['FSTP_SCREENS_CHECK'] === '1';
const VIDEO = process.env['FSTP_SCREENS_VIDEO'] === '1';

/** The size of a clip: the light view, cut to a 16:10 frame. */
const CLIP = { width: 1280, height: 800 } as const;

/** The signed-in state of a context, as Playwright saves it. */
type SignedIn = Awaited<ReturnType<BrowserContext['storageState']>>;

/** The three views of every page. */
const VIEWS = [
  { view: 'light', width: 1280, height: 900, scheme: 'light' },
  { view: 'dark', width: 1280, height: 900, scheme: 'dark' },
  { view: 'mobile', width: 390, height: 844, scheme: 'light' },
] as const;

/** The scene the cell holds now, so entries of one scene share it. */
let sceneOnCell: string | null = null;

/** Chooses `scene` on the front door unless the cell holds it already. */
async function holdScene(browser: Browser, scene: string): Promise<void> {
  if (sceneOnCell === scene) return;
  const door = await FrontDoor.open(browser, suiteCell());
  try {
    await door.chooseScene(scene);
    sceneOnCell = scene;
  } finally {
    await door.close();
  }
}

/** The demo sign-in link of `who` in the scene on the cell. */
async function signInHref(browser: Browser, who: RegExp): Promise<string> {
  const cell = suiteCell();
  const door = await FrontDoor.open(browser, cell);
  try {
    const link = door.signIn(who);
    await expect(link, `the front door offers "Sign in as" for ${who.source}`).toHaveCount(1);
    return new URL((await link.getAttribute('href')) ?? '', cell.control).href;
  } finally {
    await door.close();
  }
}

/** Records console errors, uncaught errors and CSP violations of `page`. */
function watch(page: Page): string[] {
  const seen: string[] = [];
  page.on('console', (m) => {
    // A failed load is reported below with its URL, which the console line lacks.
    if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) seen.push(`console error: ${m.text()}`);
  });
  page.on('response', (r) => {
    if (r.status() >= 400) seen.push(`${r.status()} on ${new URL(r.url()).pathname}`);
  });
  page.on('pageerror', (e) => seen.push(`uncaught: ${e.message}`));
  return seen;
}

/** The structural problems of the page on show (run in the page). */
function pageProblems(narrow: boolean): string[] {
  const out: string[] = [];
  const violations = (window as unknown as { __fstpCsp?: string[] }).__fstpCsp ?? [];
  for (const v of violations) out.push(`CSP or Trusted Types violation: ${v}`);
  const main = document.querySelector('main');
  if (main === null || (main.textContent ?? '').trim() === '') out.push('no main, or main is empty');
  if (document.querySelector('h1') === null) out.push('no h1');
  if (narrow && document.documentElement.scrollWidth > window.innerWidth + 1) {
    out.push(`scrolls sideways: ${document.documentElement.scrollWidth}px wide in a ${window.innerWidth}px view`);
  }
  const visible = (el: Element): boolean => {
    const r = (el as HTMLElement).getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
  };
  const named = (el: Element): boolean =>
    (el.getAttribute('aria-label') ?? '').trim() !== '' ||
    (el.getAttribute('aria-labelledby') ?? '').trim() !== '' ||
    (el.getAttribute('title') ?? '').trim() !== '';
  const describe = (el: Element): string =>
    `<${el.tagName.toLowerCase()}${el.id ? ` id="${el.id}"` : ''}${el.getAttribute('name') ? ` name="${el.getAttribute('name')}"` : ''}>`;
  for (const el of Array.from(document.querySelectorAll('input, select, textarea'))) {
    const type = (el.getAttribute('type') ?? '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'image'].includes(type) || !visible(el)) continue;
    const labels = (el as HTMLInputElement).labels;
    if ((labels === null || labels.length === 0) && !named(el)) out.push(`control without a label: ${describe(el)}`);
  }
  for (const el of Array.from(document.querySelectorAll('button, a[href], [role="button"]'))) {
    if (!visible(el)) continue;
    const text = (el.textContent ?? '').trim();
    const imgAlt = Array.from(el.querySelectorAll('img[alt]')).some((i) => (i.getAttribute('alt') ?? '').trim() !== '');
    if (text === '' && !imgAlt && !named(el)) out.push(`button or link without a name: ${describe(el)}`);
  }
  for (const img of Array.from(document.querySelectorAll('img'))) {
    if (!img.hasAttribute('alt')) out.push(`image without alt: ${img.getAttribute('src') ?? ''}`);
  }
  const ids = new Map<string, number>();
  for (const el of Array.from(document.querySelectorAll('[id]'))) ids.set(el.id, (ids.get(el.id) ?? 0) + 1);
  for (const [id, n] of ids) if (n > 1) out.push(`duplicate id "${id}" (${n} times)`);
  return out;
}

/** Opens `screen` in `context` and settles it. */
async function open(context: BrowserContext, origin: string, screen: Screen, signIn: string | null): Promise<{ page: Page; seen: string[] }> {
  const page = await context.newPage();
  await page.addInitScript(() => {
    const w = window as unknown as { __fstpCsp: string[] };
    w.__fstpCsp = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      w.__fstpCsp.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  const seen = watch(page);
  if (signIn !== null) {
    await page.goto(signIn);
    await page.waitForURL((u) => u.origin === origin && u.pathname.startsWith('/app'));
  }
  await page.goto(`${origin}${screen.path}`);
  await expect(page.locator('main')).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  // Late reads (counts, roles) draw after the page settles; give them a moment.
  await page.waitForLoadState('networkidle');
  return { page, seen };
}

/**
 * Replaces the values a fresh cell draws at random (the hex part of a
 * synthetic email) with a fixed text, so an unchanged page gives the same
 * picture on both sides (run in the page, after the checks).
 */
function steadyText(): void {
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n !== null; n = walk.nextNode()) {
    const t = n.nodeValue ?? '';
    const s = t.replace(/(synthetic-[a-z0-9-]*?)-[0-9a-f]{8,}(@e2e\.invalid)/g, '$1$2');
    if (s !== t) n.nodeValue = s;
  }
}

/**
 * Records `screen` loading, then scrolling to its end, into
 * `<name>.webm`. The context starts signed in as `state`, so the clip
 * holds the page alone and no sign-in.
 */
async function record(browser: Browser, origin: string, screen: Screen, state: SignedIn): Promise<void> {
  const context = await browser.newContext({
    viewport: CLIP,
    colorScheme: 'light',
    storageState: state,
    recordVideo: { dir: join(OUT, '.video'), size: CLIP },
  });
  const page = await context.newPage();
  try {
    await page.goto(`${origin}${screen.path}`);
    await expect(page.locator('main')).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await page.waitForLoadState('networkidle');
    await page.evaluate(steadyText);
    await page.waitForTimeout(1500);
    const end = await page.evaluate(() => document.documentElement.scrollHeight - window.innerHeight);
    for (let y = 0; y < end; y += 40) {
      await page.mouse.wheel(0, 40);
      await page.waitForTimeout(30);
    }
    await page.waitForTimeout(1000);
  } finally {
    await context.close();
  }
  const video = page.video();
  if (video !== null) {
    await video.saveAs(join(OUT, `${screen.name}.webm`));
    await video.delete();
  }
}

mkdirSync(OUT, { recursive: true });

for (const screen of SCREENS) {
  test(`adr014_screen_${screen.name.replace(/-/g, '_')}`, async ({ browser }) => {
    const cell = suiteCell();
    await holdScene(browser, screen.scene);
    const problems: string[] = [];
    let state: SignedIn | null = null;
    for (const v of VIEWS) {
      const context = await browser.newContext({
        viewport: { width: v.width, height: v.height },
        colorScheme: v.scheme,
        reducedMotion: 'reduce',
      });
      try {
        const href = screen.person === null ? null : await signInHref(browser, screen.person);
        const { page, seen } = await open(context, cell.origin, screen, href);
        const found = [...seen, ...(await page.evaluate(pageProblems, v.view === 'mobile'))];
        await page.evaluate(steadyText);
        await page.screenshot({ path: join(OUT, `${screen.name}.${v.view}.png`), fullPage: true, animations: 'disabled', caret: 'hide' });
        problems.push(...found.map((p) => `${v.view}: ${p}`));
        if (VIDEO && v.view === 'light') state = await context.storageState();
      } finally {
        await context.close();
      }
    }
    if (state !== null) await record(browser, cell.origin, screen, state);
    appendFileSync(join(OUT, 'problems.jsonl'), `${JSON.stringify({ name: screen.name, path: screen.path, problems })}\n`);
    if (CHECK) expect(problems, `${screen.path} has no page problems`).toEqual([]);
  });
}
