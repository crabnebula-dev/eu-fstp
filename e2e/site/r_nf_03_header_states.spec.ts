/**
 * The top bar of the `/app/` shell for a visitor and for a person signed
 * in with a passkey (R-NF-03, ADR-030). The demo sign-in state is
 * checked in `demo.spec.ts` `demo_signin_one_click`.
 *
 * - A visitor on a page anyone may open sees Sign in, which leads to the
 *   login page and back, and no Account menu, Security link or Sign out.
 *   The brand is the tenant's name or logo, never the platform mark, and
 *   it does not link to the home page a visitor may not open.
 * - A person signed in with a passkey sees the Account menu with Sign out,
 *   and no Sign in.
 *
 * Every person and text is synthetic.
 */

import { expect } from '@playwright/test';
import { test } from '../playwright.config';
import { freshCell, newApplicant } from '../applicant/support';

test.describe('top bar states', () => {
  test.describe.configure({ timeout: 120_000 });

  /** R-NF-03: a visitor gets Sign in and nothing of an account. */
  test('r_nf_03_visitor_top_bar_offers_sign_in', async ({ browser, request }) => {
    const { origin, control } = await freshCell(request);
    await control.scenario('OPEN_CALL');
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await page.goto(`${origin}/app/invitation`);
      const header = page.locator('header').first();
      const signIn = header.locator('[data-sign-in]');
      await expect(signIn, 'one Sign in').toHaveCount(1);
      await expect(signIn).toHaveText('Sign in');
      await expect(header.locator('[data-user-menu]'), 'no Account menu').toHaveCount(0);
      await expect(page.locator('[data-signout]'), 'no Sign out').toHaveCount(0);
      await expect(page.locator('a[data-nav="account"]'), 'no Security link').toHaveCount(0);
      await expect(page.locator('aside.sidebar'), 'no sidebar').toBeHidden();
      await expect(header.locator('.brand-mark'), 'no platform mark once the tenant name is read').toHaveCount(0);
      await expect(header.locator('a[data-brand]'), 'the brand does not link to the closed home page').toHaveCount(0);
      await signIn.click();
      await page.waitForURL((u) => u.pathname === '/auth/login');
      expect(new URL(page.url()).searchParams.get('next'), 'the login page brings the visitor back').toBe('/app/invitation');
    } finally {
      await context.close();
    }
  });

  /** R-NF-03: a person signed in with a passkey keeps the Account menu and gets no Sign in. */
  test('r_nf_03_signed_in_top_bar_keeps_the_account_menu', async ({ browser, request }) => {
    const { origin, control } = await freshCell(request);
    await control.scenario('OPEN_CALL');
    const context = await browser.newContext();
    try {
      const { page } = await newApplicant(() => context.newPage(), control, origin, 'topbar');
      await page.goto(`${origin}/app/invitation`);
      const header = page.locator('header').first();
      await expect(header.locator('[data-user-menu]'), 'the Account menu').toBeVisible();
      await expect(header.locator('[data-sign-in]'), 'no Sign in').toHaveCount(0);
      await header.locator('[data-user-menu]').click();
      await expect(header.locator('[data-signout]'), 'Sign out in the menu').toBeVisible();
      await expect(page.locator('aside.sidebar [data-role-chip]'), 'the role line in words').not.toHaveText('');
    } finally {
      await context.close();
    }
  });
});
