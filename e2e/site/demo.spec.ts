/**
 * The demo front door and the demo sign-in of `fstp-e2e-cell` (lane
 * m4/site scope items 7 and 8; Daniel, 2026-11-04: "for the demo it
 * makes NO SENSE to have to use and generate passkeys"). Test only: the
 * cell is the test-only binary of layering rule A9.
 *
 * - demo_front_door: `/demo` names the scene, then lists each synthetic
 *   person with their role, a sign-in link and one line on what they can
 *   do, styled on the tokens (I-70). The contract of
 *   `e2e/navigation/support.ts` `DemoPage` still holds.
 * - demo_signin_one_click: on a cell started with `--demo-signin`, one
 *   click on "Sign in as <name>" lands an applicant, a reviewer and a
 *   coordinator on `/app/`, signed in as that person, with no WebAuthn
 *   call and no virtual authenticator. The top bar shows "Demo sign-in"
 *   on every page. A step-up still opens, with a plain Confirm button,
 *   and still guards the command (R-LG-03).
 * - demo_signin_token_refusals: a reused, expired or forged token is
 *   refused, each paired with a fresh token that works.
 * - demo_switch_person (lane m4/demo-switch): the top bar notice of a
 *   demo session is a "Switch person" control. It lists the people of
 *   the scene with their roles and work, marks the current person, and
 *   one click signs in as another person in the same tab (R-NF-03).
 * - demo_signin_absent_without_flag: the cell started without the flag
 *   answers 404 on the demo sign-in route, offers no "Sign in as" link,
 *   and shows no demo notice in a passkey session. The Rust half,
 *   `crates/fstp-web/tests/demo_signin_absent.rs`, checks that the
 *   platform's routes and `fstp-web` hold no such route.
 *
 * The demo sign-in specs start cells of their own on free loopback ports
 * (`contract.ts` `OwnCell`), so one run covers the cell with and without
 * the flag. Every person and text is synthetic.
 */

import { expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { SESSION_COOKIE, VirtualAuthenticator, call, sessionStatus, test } from '../playwright.config';
import { DemoPage } from '../navigation/support';
import { API, APP, IDENTITY_UI, M4Control, SETTING_UI } from '../creator/contract';
import {
  DEMO_CONFIRM,
  DEMO_NOTICE,
  DEMO_SIGNIN_FLAG,
  DEMO_PEOPLE_PATH,
  DEMO_SIGNIN_PATH,
  DEMO_SWITCH_PATH,
  DEMO_TOKEN_MICROS,
  DOOR,
  FrontDoor,
  OwnCell,
  SITE,
  forgedToken,
  randomToken,
  suiteCell,
  tokenProblems,
  watchWebAuthn,
} from './contract';
import { HOME, settle } from '../navigation/support';

// A step that waits on a navigation or an action fails within half a minute, not at the test timeout.
test.use({ navigationTimeout: 30_000, actionTimeout: 30_000 });

/** The words a role line on the front door may hold. */
const ROLE_WORDS =
  /applicant|guardian|coordinator|committee member|committee chair|irc member|programme manager|tenant admin|no role/i;

// ---------------------------------------------------------------------------
// demo_front_door
// ---------------------------------------------------------------------------

test.describe('demo front door', () => {
  test.describe.configure({ timeout: 240_000 });

  /** Scope item 7: the front door names the scene and each person by role, with a link and a line. */
  test('demo_front_door', async ({ browser }) => {
    const cell = suiteCell();
    const door = await FrontDoor.open(browser, cell);
    try {
      for (const [href, scene, people] of [
        ['/demo/applicant?at=STAGE2', /STAGE2/, [
          [DOOR.c1, /coordinator/i],
          [DOOR.r1, /committee member/i],
          [DOOR.m1, /programme manager/i],
          [DOOR.leadX, /applicant/i],
        ]],
        ['/demo/review?stage=stage1', /stage1/, [
          [DOOR.c1, /coordinator/i],
          [DOOR.r1, /committee member/i],
          [DOOR.h1, /committee chair/i],
          [DOOR.i1, /irc member/i],
        ]],
        ['/demo/reset', /reset/i, [[DOOR.a1, /tenant admin/i]]],
      ] as const) {
        await door.chooseScene(href);
        await expect(door.page.locator(SITE.demo.scene), `${href}: the front door names the scene`).toContainText(scene);
        const items = door.items();
        expect(await items.count(), `${href}: the front door lists people`).toBeGreaterThan(0);
        for (let i = 0; i < (await items.count()); i += 1) {
          const it = items.nth(i);
          const text = (await it.innerText()).replace(/\s+/g, ' ').trim();
          await expect(it.locator(SITE.demo.role), `${href}: "${text}" names a role`).toHaveText(ROLE_WORDS);
          const does = (await it.locator(SITE.demo.does).innerText()).trim();
          expect(does, `${href}: "${text}" says what the person can do`).not.toBe('');
          expect(does.split(/\s+/).length, `${href}: one short line for "${text}"`).toBeLessThan(40);
          await expect(it.locator('small'), `${href}: "${text}" shows a synthetic email`).toHaveText(/@e2e\.invalid$/);
          const first = it.locator('a').first();
          const link = new URL((await first.getAttribute('href')) ?? '', cell.control);
          expect(link.origin, `${href}: the sign-in link of "${text}" is on the cell origin`).toBe(cell.origin);
          expect(link.hash.length, `${href}: the sign-in token of "${text}" travels in the fragment`).toBeGreaterThan(1);
        }
        for (const [who, role] of people) {
          await expect(door.item(who), `${href}: lists ${who.source}`).toHaveCount(1);
          await expect(door.item(who).locator(SITE.demo.role), `${href}: ${who.source} is a ${role.source}`).toHaveText(role);
        }
        for (const scheme of ['light', 'dark'] as const) {
          expect(await tokenProblems(door.page, scheme, `/demo ${href}`), `I-70: the front door on the tokens`).toEqual([]);
        }
        await door.page.emulateMedia({ colorScheme: 'light' });
      }
    } finally {
      await door.close();
    }

    // The click-through contract of `e2e/navigation/support.ts` still reads the page.
    const demo = await DemoPage.open(browser);
    try {
      await demo.chooseScene('/demo/applicant?at=STAGE2');
      const listed = await demo.people();
      expect(listed.length, 'DemoPage.people() still reads the people').toBeGreaterThan(0);
      for (const p of listed) {
        expect(new URL(p.link).pathname, `${p.label}: the first link stays the one-time enrolment link`).toBe('/auth/invite');
      }
    } finally {
      await demo.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Demo sign-in on a cell started with the flag
// ---------------------------------------------------------------------------

/** A context with no virtual authenticator, watching WebAuthn calls. */
async function bareContext(browser: Browser): Promise<{
  readonly context: BrowserContext;
  readonly page: Page;
  readonly webauthn: () => readonly string[];
}> {
  const context = await browser.newContext();
  const w = await watchWebAuthn(context);
  const page = await context.newPage();
  return { context, page, webauthn: w.calls };
}

/**
 * Opens the front door of `own` in `page`, chooses nothing, and clicks
 * the "Sign in as" link of `who`. Returns the page that shows the cell
 * origin after the click: the same page, or the one the link opened.
 */
async function clickSignIn(page: Page, own: OwnCell, who: RegExp): Promise<Page> {
  await page.goto(`${own.cell.control}/demo`);
  const link = page
    .locator('xpath=//h2[starts-with(normalize-space(.), "People of this scene")]/following-sibling::ul[1]/li')
    .filter({ hasText: who })
    .locator(SITE.demo.signIn);
  await expect(link, `the front door offers "Sign in as" for ${who.source}`).toHaveCount(1);
  await expect(link).toHaveAccessibleName(/^Sign in as \S/);
  const href = new URL((await link.getAttribute('href')) ?? '', own.cell.control);
  expect(href.origin, 'the demo sign-in link is on the cell origin').toBe(own.cell.origin);
  expect(href.pathname).toBe(DEMO_SIGNIN_PATH);
  expect(href.search, 'no token in the query string').toBe('');
  expect(href.hash.length, 'the demo token travels in the fragment').toBeGreaterThan(1);
  const target = await link.getAttribute('target');
  if (target === '_blank') {
    const [opened] = await Promise.all([page.context().waitForEvent('page'), link.click()]);
    return opened;
  }
  await link.click();
  return page;
}

/** The person landed on `/app/` of `origin`, signed in, with the demo notice in the top bar. */
async function expectDemoHome(page: Page, origin: string, why: string): Promise<void> {
  await page.waitForURL((u) => u.origin === origin && u.pathname === HOME);
  await settle(page);
  await expect(page.locator('main #home'), `${why}: the home page`).toBeVisible();
  await expect(page.locator('header').getByText(DEMO_NOTICE), `${why}: the top bar shows "${DEMO_NOTICE}"`).toBeVisible();
  expect(await sessionStatus(page, origin), `${why}: the session is admitted`).toBe(200);
}

/** The front door's "Sign in as" link of `who`, read in a context of its own. */
async function signInHref(browser: Browser, own: OwnCell, who: RegExp): Promise<string> {
  const door = await FrontDoor.open(browser, own.cell);
  try {
    const link = door.signIn(who);
    await expect(link, `the front door offers "Sign in as" for ${who.source}`).toHaveCount(1);
    return new URL((await link.getAttribute('href')) ?? '', own.cell.control).href;
  } finally {
    await door.close();
  }
}

/** A refused demo token: an alert, no landing on `/app/`, no session and no session cookie. */
async function expectRefused(page: Page, origin: string, why: string): Promise<void> {
  await expect(page.getByRole('alert').first(), `${why}: the page says the sign-in is refused`).toBeVisible();
  expect(new URL(page.url()).pathname, `${why}: the person is not on the home page`).not.toBe(HOME);
  expect(await sessionStatus(page, origin), `${why}: no session is admitted`).not.toBe(200);
  const cookies = await page.context().cookies(origin);
  expect(cookies.map((c) => c.name), `${why}: no session cookie is set`).not.toContain(SESSION_COOKIE);
}

test.describe('demo sign-in with the flag', () => {
  test.describe.configure({ timeout: 300_000 });
  let own: OwnCell | null = null;
  const cellOf = (): OwnCell => {
    if (own === null) throw new Error(`the cell with ${DEMO_SIGNIN_FLAG} did not start`);
    return own;
  };

  // Each test starts a cell of its own, so each one reports its own reason.
  test.beforeEach(async () => {
    own = await OwnCell.start([DEMO_SIGNIN_FLAG]);
  });
  test.afterEach(async () => {
    await own?.stop();
    own = null;
  });

  /**
   * Scope item 8: one click signs in an applicant, a reviewer and a
   * coordinator, with no WebAuthn call, and every page shows the notice.
   * R-LG-03: a step-up still opens and still guards the command.
   */
  test('demo_signin_one_click', async ({ browser, request }) => {
    const c = cellOf();
    const door = await FrontDoor.open(browser, c.cell);
    try {
      await door.chooseScene('/demo/applicant?at=STAGE2');
    } finally {
      await door.close();
    }
    for (const [who, work, label] of [
      [DOOR.leadX, 'proposal', 'applicant'],
      [DOOR.r1, 'assignments', 'reviewer'],
      [DOOR.c1, 'intake', 'coordinator'],
    ] as const) {
      const bare = await bareContext(browser);
      try {
        const page = await clickSignIn(bare.page, c, who);
        await expectDemoHome(page, c.cell.origin, label);
        // R-NF-03: a demo session is signed in, so the top bar keeps the Account menu and offers no Sign in.
        await expect(page.locator('header [data-user-menu]'), `${label}: the Account menu`).toBeVisible();
        await expect(page.locator('header [data-sign-in]'), `${label}: no Sign in`).toHaveCount(0);
        const link = page.locator(SITE.workLink(work)).first();
        await expect(link, `${label}: the home page lists the ${work} work of that person`).toBeVisible();
        await link.click();
        await page.waitForURL((u) => u.pathname !== HOME);
        await settle(page);
        await expect(page.locator('header').getByText(DEMO_NOTICE), `${label}: every page shows the notice`).toBeVisible();
        // The M3 account page of the same session says so too.
        await page.goto(`${c.cell.origin}/auth/account`);
        await expect(page.locator('header').getByText(DEMO_NOTICE), `${label}: the account page shows the notice`).toBeVisible();
        expect(bare.webauthn(), `${label}: no WebAuthn call`).toEqual([]);
      } finally {
        await bare.context.close();
      }
    }

    // The step-up of a high-risk action: the tenant admin changes P-69.
    const reset = await FrontDoor.open(browser, c.cell);
    let email = '';
    try {
      await reset.chooseScene('/demo/reset');
      email = (await reset.item(DOOR.a1).locator('small').innerText()).trim();
    } finally {
      await reset.close();
    }
    const bare = await bareContext(browser);
    try {
      const page = await clickSignIn(bare.page, c, DOOR.a1);
      const origin = c.cell.origin;
      await expectDemoHome(page, origin, 'tenant admin');

      // Identity first, as for every tenant admin (`e2e/creator/support.ts` `verifyOnIdentityPage`).
      const control = new M4Control(request, c.cell);
      await page.goto(`${origin}${APP.identity}`);
      const started = page.waitForResponse(
        (r) => new URL(r.url()).pathname === API.meVerification && r.request().method() === 'POST',
      );
      await page.locator(IDENTITY_UI.verify).click();
      expect((await started).ok(), 'the verification starts').toBe(true);
      await control.verify(await control.account(email));

      await page.goto(`${origin}${APP.setting('p69')}`);
      const current = page.locator(SETTING_UI.current);
      await expect(current).toBeVisible();
      const was = (await current.innerText()).trim();
      const next = was === 'MIT' ? 'Apache-2.0' : 'MIT';
      const dialog = page.locator(SITE.stepup.dialog);
      const confirm = page.locator(SITE.stepup.confirm);

      await page.locator(SETTING_UI.value).selectOption(next);
      await page.locator(SETTING_UI.save).click();
      await expect(dialog, 'R-LG-03: the step-up still opens').toBeVisible();
      await expect(confirm).toHaveAccessibleName(DEMO_CONFIRM);
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await page.reload();
      await expect(page.locator(SETTING_UI.current), 'R-LG-03: a cancelled step-up changes nothing').toHaveText(was);

      await page.locator(SETTING_UI.value).selectOption(next);
      await page.locator(SETTING_UI.save).click();
      await expect(dialog).toBeVisible();
      await confirm.click();
      await expect(dialog).toBeHidden();
      await page.reload();
      await expect(page.locator(SETTING_UI.current), 'the confirmed step-up lets the command run').toHaveText(next);
      expect(bare.webauthn(), 'the demo step-up makes no WebAuthn call').toEqual([]);
    } finally {
      await bare.context.close();
    }
  });

  /**
   * Lane m4/demo-switch, R-NF-03: the "Switch person" control in the top
   * bar lists the people of the scene with their roles and the line on
   * what they can do, marks the current person, and signs in as another
   * person in the same tab with one click. It works from `/app/` and
   * from the M3 account page. Its routes answer a demo session only, and
   * a switch token is single use.
   */
  test('demo_switch_person', async ({ browser }, testInfo) => {
    const c = cellOf();
    const origin = c.cell.origin;
    const door = await FrontDoor.open(browser, c.cell);
    try {
      await door.chooseScene('/demo/review?stage=stage1');
    } finally {
      await door.close();
    }
    const bare = await bareContext(browser);
    try {
      const page = await clickSignIn(bare.page, c, DOOR.c1);
      await expectDemoHome(page, origin, 'coordinator');
      const chip = page.locator(SITE.roleChip).first();
      await expect(chip, 'the role chip names the coordinator').toHaveText(/coordinator/i);

      // The notice is the switch control, and names the person signed in now.
      const control = page.locator(SITE.demo.switchControl);
      await expect(control, 'one switch control in the top bar').toHaveCount(1);
      await expect(control).toHaveAccessibleName(/Demo sign-in: Coordinator C1\. Switch person/);
      await expect(control).toHaveAttribute('aria-haspopup', 'dialog');

      // It opens a dialog with every person of the scene.
      await control.click();
      const dialog = page.locator(SITE.demo.switchDialog);
      await expect(dialog, 'the switcher opens').toBeVisible();
      await expect(dialog.getByRole('heading', { name: 'Switch person' })).toBeVisible();
      await expect(dialog, 'the switcher names the scene').toContainText('Scene: stage1');
      const people = dialog.locator(SITE.demo.switchPerson);
      await expect(people.first()).toBeVisible();
      const count = await people.count();
      expect(count, 'the switcher lists the people of the scene').toBeGreaterThan(3);
      for (let i = 0; i < count; i += 1) {
        const p = people.nth(i);
        await expect(p.locator('[data-demo-roles]'), 'each person shows their roles').toHaveText(/\S/);
        const does = (await p.locator(SITE.demo.does).innerText()).trim();
        expect(does, 'each person shows what they can do').not.toBe('');
        expect(does.split(/\s+/).length, 'one short line').toBeLessThan(40);
      }
      const me = people.filter({ hasText: DOOR.c1 });
      await expect(me, 'the current person is listed').toHaveCount(1);
      await expect(me).toHaveAttribute('aria-current', 'true');
      await expect(me.locator('[data-demo-current]'), 'the current person is marked').toHaveText('Signed in now');
      await expect(me.getByRole('button'), 'the current person has no switch button').toHaveCount(0);
      await expect(dialog.locator('[aria-current="true"]'), 'one current person').toHaveCount(1);
      const r1 = people.filter({ hasText: DOOR.r1 });
      await expect(r1.locator('[data-demo-roles]')).toHaveText(/Committee member/);
      await expect(r1.locator(SITE.demo.does)).toHaveText(/review assignment/);
      await page.screenshot({ path: testInfo.outputPath('demo-switch-open.png'), fullPage: false });

      // Escape closes it and gives focus back to the control (R-NF-03).
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await expect(control).toBeFocused();
      await expect(control).toHaveAttribute('aria-expanded', 'false');

      // One click signs in as the committee member in the same tab.
      const tabs = bare.context.pages().length;
      await control.click();
      const switched = page.waitForEvent('load');
      await dialog.getByRole('button', { name: 'Sign in as Committee member R1' }).click();
      await switched;
      await expectDemoHome(page, origin, 'committee member after the switch');
      await expect(page.locator(SITE.roleChip).first(), 'the role chip names the committee member').toHaveText(/committee member/i);
      await expect(page.locator(SITE.demo.switchControl)).toHaveAccessibleName(/Committee member R1/);
      expect(bare.context.pages().length, 'the switch stays in the same tab').toBe(tabs);

      // From the M3 account page, back to the coordinator.
      await page.goto(`${origin}/auth/account`);
      const again = page.locator(SITE.demo.switchControl);
      await expect(again, 'the account page has the switch control').toBeVisible();
      await again.click();
      await expect(page.locator(SITE.demo.switchDialog).locator('[aria-current="true"]')).toContainText('Committee member R1');
      const back = page.waitForEvent('load');
      await page.locator(SITE.demo.switchDialog).getByRole('button', { name: 'Sign in as Coordinator C1' }).click();
      await back;
      await expectDemoHome(page, origin, 'coordinator after the switch from the account page');
      await expect(page.locator(SITE.roleChip).first()).toHaveText(/coordinator/i);
      expect(bare.webauthn(), 'no WebAuthn call').toEqual([]);

      // The routes: a person outside the scene is refused, and a token works once.
      const outside = await call(page, origin, 'POST', DEMO_SWITCH_PATH, { account: '987654321' });
      expect(outside.status, 'a switch to an account outside the scene is refused').toBe(403);
      const listed = await call(page, origin, 'GET', DEMO_PEOPLE_PATH);
      const people2 = (JSON.parse(listed.body) as { people: { account: string; name: string }[] }).people;
      const h1 = people2.find((p) => DOOR.h1.test(p.name));
      expect(h1, 'the people list names the chair').toBeDefined();
      const issued = await call(page, origin, 'POST', DEMO_SWITCH_PATH, { account: h1?.account ?? '' });
      expect(issued.status).toBe(200);
      const token = (JSON.parse(issued.body) as { token: string }).token;
      expect((await call(page, origin, 'POST', DEMO_SIGNIN_PATH, { token })).status, 'the switch token works once').toBe(200);
      expect((await call(page, origin, 'POST', DEMO_SIGNIN_PATH, { token })).status, 'a used switch token is refused').toBe(403);
    } finally {
      await bare.context.close();
    }

    // Without a demo session both routes refuse.
    const anon = await bareContext(browser);
    try {
      await anon.page.goto(`${origin}/auth/login`);
      expect((await call(anon.page, origin, 'GET', DEMO_PEOPLE_PATH)).status, 'no people list without a session').toBe(401);
      expect((await call(anon.page, origin, 'POST', DEMO_SWITCH_PATH, { account: '1' })).status, 'no switch without a session').toBe(401);
    } finally {
      await anon.context.close();
    }
  });

  /** Scope item 8: the cell refuses a reused, an expired and a forged token. */
  test('demo_signin_token_refusals', async ({ browser, request }) => {
    const c = cellOf();
    const origin = c.cell.origin;
    const door = await FrontDoor.open(browser, c.cell);
    try {
      await door.chooseScene('/demo/applicant?at=STAGE2');
    } finally {
      await door.close();
    }
    const open = async (href: string): Promise<{ context: BrowserContext; page: Page }> => {
      const b = await bareContext(browser);
      await b.page.goto(href);
      return { context: b.context, page: b.page };
    };

    // Reused: the first use signs in, the second is refused.
    const once = await signInHref(browser, c, DOOR.c1);
    const first = await open(once);
    try {
      await expectDemoHome(first.page, origin, 'the first use of a token');
    } finally {
      await first.context.close();
    }
    const again = await open(once);
    try {
      await expectRefused(again.page, origin, 'a reused token');
    } finally {
      await again.context.close();
    }

    // Forged: one character changed, and a random token of the same length.
    for (const [what, forge] of [
      ['a token with one character changed', forgedToken],
      ['a random token', randomToken],
    ] as const) {
      const genuine = await signInHref(browser, c, DOOR.r1);
      const bad = await open(forge(genuine));
      try {
        await expectRefused(bad.page, origin, what);
      } finally {
        await bad.context.close();
      }
      const good = await open(genuine);
      try {
        await expectDemoHome(good.page, origin, `the genuine token beside ${what}`);
      } finally {
        await good.context.close();
      }
    }
    const empty = await open(`${origin}${DEMO_SIGNIN_PATH}`);
    try {
      await expectRefused(empty.page, origin, 'no token');
    } finally {
      await empty.context.close();
    }

    // Expired: older than its lifetime on the cell clock.
    const stale = await signInHref(browser, c, DOOR.leadX);
    await c.control(request).advanceClock(2 * DEMO_TOKEN_MICROS);
    const late = await open(stale);
    try {
      await expectRefused(late.page, origin, 'an expired token');
    } finally {
      await late.context.close();
    }
    const fresh = await open(await signInHref(browser, c, DOOR.leadX));
    try {
      await expectDemoHome(fresh.page, origin, 'a fresh token after the expired one');
    } finally {
      await fresh.context.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Without the flag
// ---------------------------------------------------------------------------

/** The demo modules of `web/src/demo`, which the cell serves only with the flag. */
const DEMO_MODULES = ['/assets/demo/notice.js', '/assets/demo/signin.js', '/assets/demo/people.js'] as const;

/** The cell's own answer to a browser navigation, before any redirect. */
interface FirstAnswer {
  readonly status: number;
  readonly location: string | null;
  readonly cookie: string | null;
}

/**
 * The first answer to the navigation that ended in `r`. Since the SA-09
 * amendment, a browser page request for a path the cell does not serve
 * is redirected (303) to home, so the final status of `page.goto` is
 * that of home, not that of the path asked for.
 */
async function firstAnswer(r: Awaited<ReturnType<Page['goto']>>): Promise<FirstAnswer> {
  if (r === null) return { status: 0, location: null, cookie: null };
  let req = r.request();
  for (let prev = req.redirectedFrom(); prev !== null; prev = req.redirectedFrom()) req = prev;
  const first = await req.response();
  if (first === null) return { status: 0, location: null, cookie: null };
  return {
    status: first.status(),
    location: await first.headerValue('location'),
    cookie: await first.headerValue('set-cookie'),
  };
}

/**
 * The answers on the demo sign-in route of `origin`, from a browser page
 * of that origin: the first answer to a `GET` navigation and to one for
 * a path that does not exist, and the status of a same-origin `POST`.
 * The browser resolves names under `localhost` (RFC 6761), and sends the
 * `Origin` and `X-FSTP-Request` fields a state-changing call needs.
 */
async function probeRoute(
  browser: Browser,
  origin: string,
): Promise<{
  readonly get: FirstAnswer;
  readonly unknown: FirstAnswer;
  readonly post: number;
  readonly people: number;
  readonly switched: number;
  readonly assets: readonly number[];
}> {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const g = await firstAnswer(await page.goto(`${origin}${DEMO_SIGNIN_PATH}`));
    const unknown = await firstAnswer(await page.goto(`${origin}${DEMO_SIGNIN_PATH}-no-such-route`));
    await page.goto(`${origin}/auth/login`);
    const p = await call(page, origin, 'POST', DEMO_SIGNIN_PATH, { token: '00' });
    const people = await call(page, origin, 'GET', DEMO_PEOPLE_PATH);
    const switched = await call(page, origin, 'POST', DEMO_SWITCH_PATH, { account: '1' });
    const assets: number[] = [];
    for (const m of DEMO_MODULES) assets.push((await page.request.get(`${origin}${m}`)).status());
    return { get: g, unknown, post: p.status, people: people.status, switched: switched.status, assets };
  } finally {
    await context.close();
  }
}

test.describe('demo sign-in without the flag', () => {
  test.describe.configure({ mode: 'serial', timeout: 300_000 });
  let plain: OwnCell | null = null;
  let flagged: OwnCell | null = null;

  test.beforeAll(async () => {
    plain = await OwnCell.start([]);
  });
  test.afterAll(async () => {
    await plain?.stop();
    await flagged?.stop();
    plain = null;
    flagged = null;
  });

  /**
   * Scope item 8, layering rule A9: without the flag the cell answers 404
   * on the demo sign-in route, both methods, and its front door offers
   * no "Sign in as" link. With the flag, the same route is served, so
   * the path checked here is the real one.
   */
  test('demo_signin_absent_without_flag', async ({ browser }) => {
    if (plain === null) throw new Error('the cell without the flag did not start');
    const origin = plain.cell.origin;
    const probe = await probeRoute(browser, origin);
    // SA-09 amendment: a page navigation to the route gets the answer of a
    // path that does not exist, 404 or the 303 to home, and no cookie.
    expect([404, 303], `GET ${DEMO_SIGNIN_PATH} without the flag`).toContain(probe.get.status);
    expect(probe.get, `GET ${DEMO_SIGNIN_PATH} without the flag answers as an unknown path`).toEqual(probe.unknown);
    expect(probe.get.cookie, `GET ${DEMO_SIGNIN_PATH} without the flag sets no cookie`).toBeNull();
    expect(probe.post, `POST ${DEMO_SIGNIN_PATH} without the flag`).toBe(404);
    expect(probe.people, `GET ${DEMO_PEOPLE_PATH} without the flag`).toBe(404);
    expect(probe.switched, `POST ${DEMO_SWITCH_PATH} without the flag`).toBe(404);
    expect(probe.assets, `the demo modules ${DEMO_MODULES.join(", ")} without the flag`).toEqual(DEMO_MODULES.map(() => 404));

    const door = await FrontDoor.open(browser, plain.cell);
    try {
      await door.chooseScene('/demo/applicant?at=STAGE2');
      await expect(door.page.locator(SITE.demo.signIn), 'no "Sign in as" link without the flag').toHaveCount(0);
      // A passkey session on the plain cell shows no demo notice.
      const first = door.item(DOOR.c1).locator('a').first();
      const invite = new URL((await first.getAttribute('href')) ?? '', plain.cell.control).href;
      const context = await browser.newContext();
      try {
        const page = await context.newPage();
        await VirtualAuthenticator.attach(page);
        await page.goto(invite);
        await page.locator('#invite-register').click();
        await page.waitForURL((u) => u.origin === origin && u.pathname === HOME);
        await settle(page);
        await expect(page.locator('header').getByText(DEMO_NOTICE), 'a passkey session shows no demo notice').toHaveCount(0);
        const answer = await call(page, origin, 'GET', DEMO_SIGNIN_PATH);
        expect(answer.status, 'the route stays absent for a signed-in person').toBe(404);
      } finally {
        await context.close();
      }
    } finally {
      await door.close();
    }

    flagged = await OwnCell.start([DEMO_SIGNIN_FLAG]);
    const served = await probeRoute(browser, flagged.cell.origin);
    expect(served.get.status, `GET ${DEMO_SIGNIN_PATH} with the flag is served`).toBe(200);
    expect(served.get, `GET ${DEMO_SIGNIN_PATH} with the flag differs from an unknown path`).not.toEqual(served.unknown);
    expect(served.people, `GET ${DEMO_PEOPLE_PATH} with the flag asks for a demo session`).toBe(401);
    expect(served.switched, `POST ${DEMO_SWITCH_PATH} with the flag asks for a demo session`).toBe(401);
    expect(served.assets, `the demo modules ${DEMO_MODULES.join(", ")} with the flag`).toEqual(DEMO_MODULES.map(() => 200));
  });
});
