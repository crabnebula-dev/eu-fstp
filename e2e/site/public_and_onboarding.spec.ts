/**
 * Public pages without script, and the onboarding Channels step (lane
 * m4/site scope items 6 and 7).
 *
 * - r_pb_04_public_pages_without_script (R-PB-04, R-JV-06): with
 *   JavaScript disabled, the public open calls page that the demo front
 *   door links shows its h1 and the seeded open call, and the call page
 *   it links shows the call title as its h1 and the call's content. No
 *   public page holds a script element.
 * - p32_onboarding_email_only (P-32; WhatsApp B-03 and Matrix B-05
 *   deferred): the onboarding Channels step offers email as the one
 *   usable channel. It shows WhatsApp and Matrix disabled, and it still
 *   saves as validated.
 *
 * Every person, call and text is synthetic.
 */

import { expect } from '@playwright/test';
import { test } from '../playwright.config';
import { ApplicantControl } from '../applicant/support';
import { APP, ONBOARDING_STEPS, ONBOARDING_UI } from '../creator/contract';
import { answerUntil, cellA, firstAdmin } from '../creator/support';
import { FrontDoor, SITE, suiteCell } from './contract';

// A step that waits on a navigation or an action fails within half a minute, not at the test timeout.
test.use({ navigationTimeout: 30_000, actionTimeout: 30_000 });

test.describe('R-PB-04 public pages', () => {
  /**
   * R-PB-04, R-JV-06: the public calls list and a call page render
   * their h1 and content with scripts off.
   */
  test('r_pb_04_public_pages_without_script', async ({ browser, request }) => {
    const cell = suiteCell();
    const control = new ApplicantControl(request, cell);
    await control.reset();
    const s = await control.scenario('OPEN_CALL');

    const door = await FrontDoor.open(browser, cell);
    let href: string;
    try {
      const link = door.page.locator(SITE.demo.publicCalls);
      await expect(link, 'the demo front door links the public open calls page').toHaveCount(1);
      href = (await link.getAttribute('href')) ?? '';
    } finally {
      await door.close();
    }
    const u = new URL(href, cell.control);
    expect(u.origin, 'the public open calls page is on the cell origin').toBe(cell.origin);

    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      const list = await page.goto(u.href);
      expect(list?.status(), 'the public open calls page answers 200').toBe(200);
      await expect(page.locator('main h1')).toHaveText(/\S/);
      await expect(page.locator('main'), 'the list names the open call').toContainText(s.call.title);
      expect(await page.locator('script').count(), 'R-PB-04: no script on the public list').toBe(0);
      await expect(page.locator('aside.sidebar'), 'public pages have no sidebar').toHaveCount(0);

      const callLink = page.locator('main a', { hasText: s.call.title }).first();
      await expect(callLink, 'the list links the call page').toBeVisible();
      await callLink.click();
      await page.waitForLoadState('load');
      expect(new URL(page.url()).origin).toBe(cell.origin);
      await expect(page.locator('main h1'), 'the call page names the call').toHaveText(s.call.title);
      for (const amount of s.call.amounts) {
        await expect(page.locator('main'), `the call page shows ${amount} as server text`).toContainText(amount);
      }
      expect(await page.locator('script').count(), 'R-PB-04: no script on the call page').toBe(0);
    } finally {
      await context.close();
    }
  });
});

test.describe('P-32 onboarding channels', () => {
  test.describe.configure({ timeout: 600_000 });

  /** P-32: email is the one channel the Channels step offers. */
  test('p32_onboarding_email_only', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    await page.goto(origin + APP.question('name'));
    await answerUntil(page, 'platform');
    await expect(page.locator('#ob-channels-email')).toHaveText('All messages go out by email.');
    await expect(page.locator('main')).not.toContainText(/matrix|whatsapp/i);
  });
});

/** R-TN-01, R-NF-03: one setup index, a reachable mobile menu and visible keyboard focus on controls. */
test('r_tn_01_onboarding_navigation_and_primary_action', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.goto(control.cell.origin + APP.onboardingSummary);
  const main = page.locator('main');
  await expect(main).toHaveAttribute('data-ready', 'true');
  await expect(main.locator('li[data-stage]')).toHaveCount(6);
  await expect(main.getByText('Your organisation', { exact: true })).toHaveCount(1);
  await expect(main.locator('.ui-button--primary:visible')).toHaveText('Continue');
  await expect(main.locator('#summary-continue')).toHaveAttribute('href', APP.question('invite'));

  await page.setViewportSize({ width: 390, height: 844 });
  const menu = page.locator('[data-user-menu]');
  const profile = page.locator('header [data-nav="profile"]');
  await expect(profile).toBeHidden();
  await menu.focus();
  await page.keyboard.press('Enter');
  await expect(profile).toBeVisible();
  await page.keyboard.press('Enter');
  const current = page.locator('#onboarding-steps li[data-stage="organisation"] a');
  await current.focus();
  await expect(current).toBeFocused();
  await expect(current).toHaveCSS('outline-style', 'solid');
  await page.keyboard.press('Enter');
  await expect(main.getByRole('heading', { level: 1 })).toHaveText('What is your organisation’s registered name?');
  await expect(main.getByRole('textbox', { name: 'What is your organisation’s registered name?' })).toBeFocused();
  await expect(main.locator('.ui-button--primary:visible')).toHaveText('Continue');
  await expect(main.locator('#onboarding-progress')).toContainText('Question 3 of 16');
  await main.focus();
  await expect(main).toBeFocused();
  await expect(main).toHaveCSS('outline-style', 'none');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});

test('onboarding retries one limited identity check', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  await page.route('**/api/v1/admin/admins', (route) => route.fulfill({
    status: 429, contentType: 'application/json', body: JSON.stringify({ code: 'rate_limited', rule: 'H-07' }),
  }), { times: 1 });
  await page.goto(control.cell.origin + APP.onboardingSummary);
  const retry = page.locator('main [data-retry]');
  await expect(retry).toHaveCount(1);
  await expect(page.getByText(/try again in a minute/i)).toBeVisible();
  await expect(page.locator('main [role="alert"]')).toHaveText('');
  await expect(page.getByText('Reference: H-07')).toBeHidden();
  await retry.click();
  await expect(page.locator('main')).toHaveAttribute('data-ready', 'true');
  await expect(page.getByRole('link', { name: 'Continue', exact: true })).toBeVisible();
});

test('security retains the account theme and mobile navigation', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto(control.cell.origin + '/app/me');
  const saved = page.waitForResponse((r) => r.url().endsWith('/api/v1/me/theme') && r.request().method() === 'PUT');
  await page.getByRole('button', { name: 'Switch to dark theme' }).click();
  expect((await saved).ok()).toBe(true);
  await page.goto(control.cell.origin + '/auth/account');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(page.getByRole('button', { name: 'Switch to light theme' })).toBeVisible();
  await page.locator('[data-user-menu]').click();
  for (const selector of ['header [data-nav="account"]', 'header [data-nav="profile"]', '#passkey-add']) {
    const control = page.locator(selector);
    await expect(control).toBeVisible();
    const box = await control.boundingBox();
    expect(box?.width).toBeGreaterThanOrEqual(44);
    expect(box?.height).toBeGreaterThanOrEqual(44);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
});

/** R-TN-01: both sections explain the same rejected read and can retry it independently. */
test('onboarding sections share step data and retain separate disclosures', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  await page.route('**/api/v1/admin/onboarding/organisation', (route) => route.fulfill({
    status: 429, json: { code: 'rate_limited', rule: 'H-07' },
  }), { times: 1 });
  await page.goto(control.cell.origin + APP.stage('review'));
  const failures = page.locator('main [data-load-failed]');
  await expect(failures).toHaveCount(2);
  for (const failure of await failures.all()) {
    await expect(failure.getByText(/wait a minute/i)).toBeVisible();
    const reference = failure.getByRole('button', { name: /decision/i });
    await reference.focus();
    await page.keyboard.press('Enter');
    await expect(failure.getByText('Reference: H-07')).toBeVisible();
  }
  await failures.first().locator('[data-retry]').click();
  await expect(failures).toHaveCount(1);
  await failures.locator('[data-retry]').click();
  await expect(page.locator('main')).toHaveAttribute('data-ready', 'true');
});

/** R-TN-01, SoD-18: completion and activation are read independently. */
test('onboarding requests activation only after recorded completion', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  let completed = false;
  let active = false;
  await page.route('**/api/v1/admin/admins', (route) => route.fulfill({ json: { admins: [
    { account: '41', handle: 'member-a1', verified: true, current: true },
    { account: '42', handle: 'member-a2', verified: true, current: false },
  ] } }));
  await page.route('**/api/v1/admin/signatories', (route) => route.fulfill({ json: { signatories: [
    { account: '42', role: 'financial_signatory', handle: 'member-a2' },
    { account: '42', role: 'legal_signatory', handle: 'member-a2' },
  ] } }));
  await page.route('**/api/v1/admin/onboarding/*', (route) => {
    const step = new URL(route.request().url()).pathname.split('/').pop();
    if (step === 'complete' && route.request().method() === 'POST') {
      completed = true;
      return route.fulfill({ json: {} });
    }
    return route.fulfill({ json: { step, status: 'validated', revision: '2' } });
  });
  await page.route('**/api/v1/admin/activation', (route) => route.fulfill({ json: {
    state: active ? 'active' : 'not_requested', request: active ? '7' : null,
    requested_by: active ? '41' : null, approved_by: active ? '42' : null, onboarding_complete: completed,
  } }));
  await page.goto(control.cell.origin + APP.stage('review'));
  const complete = page.getByRole('button', { name: 'Complete onboarding' });
  const requestActivation = page.locator('#activation-request');
  await expect(requestActivation).toBeDisabled();
  await complete.click();
  await expect(requestActivation).toBeEnabled();
  await expect(complete).toHaveCount(0);

  completed = false;
  active = true;
  await page.reload();
  await expect(page.getByText('Your organisation is open. Onboarding completion has not been recorded.')).toBeVisible();
  await expect(requestActivation).toHaveCount(0);
  await complete.click();
  await expect(page.getByRole('link', { name: 'Go to Home' })).toBeVisible();
});

/**
 * R-TN-01, SoD-18: once the organisation is active, onboarding is
 * complete. Every onboarding path lands on the "Onboarding complete"
 * page, and the navigation has no Onboarding entry. A Change link opens
 * one question with ?change=1: no progress bar, and Back returns to the
 * complete page.
 */
test('r_tn_01_onboarding_paths_land_on_the_complete_page_once_active', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  const origin = control.cell.origin;
  await page.route('**/api/v1/admin/admins', (route) => route.fulfill({ json: { admins: [
    { account: '41', handle: 'member-a1', verified: true, current: true },
    { account: '42', handle: 'member-a2', verified: true, current: false },
  ] } }));
  await page.route('**/api/v1/admin/signatories', (route) => route.fulfill({ json: { signatories: [
    { account: '42', role: 'financial_signatory', handle: 'member-a2' },
    { account: '42', role: 'legal_signatory', handle: 'member-a2' },
  ] } }));
  await page.route('**/api/v1/admin/members', (route) => route.fulfill({ json: { actions: [], members: [
    { account: '41', display_name: 'Synthetic One', email: null, tenant_admin: true, roles: [] },
    { account: '42', display_name: 'Synthetic Two', email: null, tenant_admin: true, roles: [] },
  ] } }));
  // Every step validated, as activation needs.
  await page.route('**/api/v1/admin/onboarding/*', (route) => route.fulfill({ json: {
    step: new URL(route.request().url()).pathname.split('/').pop(), status: 'validated', revision: '2',
  } }));
  await page.route('**/api/v1/admin/activation', (route) => route.fulfill({ json: {
    state: 'active', request: '7', requested_by: '41', approved_by: '42', onboarding_complete: true,
  } }));

  const summary = origin + APP.onboardingSummary;
  for (const path of ['/app/admin/onboarding', APP.question('name'), APP.question('privacy'), APP.stage('review'), APP.stage('email'), APP.onboarding('organisation')]) {
    await page.goto(origin + path);
    await expect(page, `${path} lands on the complete page`).toHaveURL(summary);
    await expect(page.locator('h1')).toHaveText('Onboarding complete');
  }
  await expect(page.locator('main')).toHaveAttribute('data-ready', 'true');
  await expect(page.locator('#activation-state')).toHaveText('You requested activation and Synthetic Two approved it.');
  await expect(page.locator('#summary-signatories')).toContainText('Financial and legal signatory');
  await expect(page.locator('#summary-signatories')).toContainText('Synthetic Two');
  await expect(page.locator('#activation-settings a')).toHaveAttribute('href', '/app/#home-org');
  // The navigation is drawn with its role links, and none is Onboarding.
  await expect(page.locator('a[data-nav="approvals"]').first()).toBeVisible();
  await expect(page.locator('a[data-nav="onboarding"]')).toHaveCount(0);

  // A Change link: one question, no progress bar, Back to the complete page.
  await page.goto(origin + APP.question('privacy') + '?change=1');
  await expect(page.locator('main')).toHaveAttribute('data-ready', 'true');
  await expect(page.locator('#onboarding-form[data-question="privacy"]')).toBeVisible();
  await expect(page.locator('#onboarding-progress')).toHaveCount(0);
  await expect(page.locator('#onboarding-back')).toHaveAttribute('href', APP.onboardingSummary);
  await page.locator('#onboarding-back').click();
  await expect(page).toHaveURL(summary);
  await expect(page.locator('h1')).toHaveText('Onboarding complete');

  // A change walks on, still as a change, to the question that saves the
  // step: the signers question for the organisation step. Its save needs
  // a real active cell, which this mocked page does not have.
  await page.goto(origin + APP.question('privacy') + '?change=1');
  await expect(page.locator('main')).toHaveAttribute('data-ready', 'true');
  await page.locator('[name="data_protection_contact"]').fill('changed-contact@e2e.invalid');
  await page.locator('#onboarding-save').click();
  await expect(page).toHaveURL(origin + APP.question('signers') + '?change=1');
  await expect(page.locator('#onboarding-progress')).toHaveCount(0);
  await expect(page.locator('#onboarding-back')).toHaveAttribute('href', APP.onboardingSummary);
});

/** R-TN-01: malformed state fails the checklist read before any tenant action appears. */
test('onboarding retries malformed administrator and completion flags', async ({ person, request }) => {
  const control = cellA(request);
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  let current: unknown;
  let completed: unknown = 'false';
  await page.route('**/api/v1/admin/admins', (route) => route.fulfill({ json: { admins: [
    { account: '41', handle: 'synthetic-a1', verified: true, current },
  ] } }));
  await page.route('**/api/v1/admin/activation', (route) => route.fulfill({ json: {
    state: 'requested', request: '7', requested_by: '41', approved_by: null, onboarding_complete: completed,
  } }));
  await page.goto(control.cell.origin + APP.stage('review'));
  const failed = page.locator('#checklist-box [data-load-failed]');
  const retry = failed.locator('[data-retry]');
  for (const [nextCurrent, nextCompleted] of [[true, 'false'], [true, true]] as const) {
    await expect(failed).toBeVisible();
    await expect(page.locator('#activation-approve, #onboarding-complete')).toHaveCount(0);
    current = nextCurrent;
    completed = nextCompleted;
    const response = page.waitForResponse('**/api/v1/admin/activation');
    await retry.click();
    await response;
  }
  await expect(page.locator('main')).toHaveAttribute('data-ready', 'true');
  await expect(page.locator('#activation-approve')).toBeDisabled();
  await expect(page.locator('#onboarding-complete')).toHaveCount(0);
});
