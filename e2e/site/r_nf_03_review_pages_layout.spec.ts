/**
 * The layout of the payment request, the ranking, the IRC cases and the
 * mailbox pages on the demo cell (R-NF-03, R-NF-04). Each page states
 * its facts as rows in words, shows amounts in euros, never shows a
 * database id as a name, and keeps one row's badge beside its action.
 * People sign in at the demo front door. Every person and value is
 * synthetic.
 */

import { expect, type Browser, type Page } from '@playwright/test';
import { test } from '../playwright.config';
import { DOOR, FrontDoor, suiteCell } from './contract';
import { Seat, WHO, X, chooseGrantScene } from '../speedrun/support';

test.use({ navigationTimeout: 30_000, actionTimeout: 30_000 });

/** Chooses a review scene of the suite cell. */
async function reviewScene(browser: Browser, stage: string): Promise<void> {
  const door = await FrontDoor.open(browser, suiteCell());
  try {
    await door.chooseScene(`/demo/review?stage=${stage}`);
  } finally {
    await door.close();
  }
}

/** Waits until the page has finished its reads. */
async function settled(page: Page): Promise<void> {
  await expect(page.locator('main h1').first()).toBeVisible();
  await expect(page.locator('main [aria-busy="true"]')).toHaveCount(0, { timeout: 20_000 });
}

test.describe('review pages layout', () => {
  test.describe.configure({ timeout: 300_000 });

  /** R-NF-04, R-PR-08: the reviewer's request page states its status as a fact row, names lines in words and shows euros. */
  test('r_nf_04_payment_request_facts_lines_and_euros', async ({ browser }) => {
    const cell = await chooseGrantScene(browser, 'UNDER_REVIEW');
    const r1 = await Seat.signIn(browser, cell, WHO.reviewer);
    const page = r1.page;
    await page.goto(`${cell.origin}/app/operations`);
    await page.locator('ul[data-task="review"] li a').first().click();
    await page.waitForURL((u) => new RegExp(`/app/grants/${X}/payments/\\d+$`).test(u.pathname));
    await settled(page);
    const status = page.locator('#pay-status');
    await expect(status).toHaveAttribute('data-status', 'UNDER_REVIEW');
    expect(await status.evaluate((e) => e.tagName), 'the status is a value of the fact rows').toBe('DD');
    const first = page.locator('#pay-lines-table tbody tr').first();
    await expect(first.locator('th')).toHaveText('Line 1');
    const milestone = (await first.getAttribute('data-milestone')) ?? '';
    expect(milestone, 'the row keeps its milestone as a hook').not.toBe('');
    await expect(first, 'no milestone id as a name').not.toContainText(milestone);
    await expect(first.locator('td').first(), 'the requested amount in euros').toContainText('€');
    // The links to the grant and to Operations come after the review.
    const review = await page.locator('#pay-review').boundingBox();
    const grant = await page.locator('#pay-reviewer-grant').boundingBox();
    expect(review !== null && grant !== null && grant.y > review.y, 'the quiet links follow the work').toBe(true);
    await r1.close();
  });

  /** R-NF-03, R-NF-04: the ranking table stays inside the content column, names each proposal and shows euros. */
  test('r_nf_03_ranking_table_fits_the_column_in_euros', async ({ browser }) => {
    await reviewScene(browser, 'ranked');
    const cell = suiteCell();
    const h1 = await Seat.signIn(browser, cell, DOOR.h1);
    const page = h1.page;
    await page.goto(`${cell.origin}/app/calls/1/ranking`);
    await settled(page);
    const table = page.locator('#ranking-table');
    await expect(table.locator('tbody tr').first()).toBeVisible();
    const column = await page.locator('main h1').first().boundingBox();
    const box = await table.boundingBox();
    expect(column !== null && box !== null && box.x + box.width <= column.x + column.width + 1, 'the table ends inside the column').toBe(true);
    const row = table.locator('tbody tr[data-recused="false"]').first();
    await expect(row).toContainText(/Proposal \d+/);
    await expect(row).toContainText('€');
    await expect(table.locator('thead th')).not.toContainText(['Title and neutral summary']);
    await h1.close();
  });

  /** R-NF-03: the IRC cases page lists each case as a link named by its proposal, with its state in words. */
  test('r_nf_03_irc_cases_are_linked_rows_with_word_badges', async ({ browser }) => {
    await reviewScene(browser, 'irc_review');
    const cell = suiteCell();
    const i1 = await Seat.signIn(browser, cell, DOOR.i1);
    const page = i1.page;
    await page.goto(`${cell.origin}/app/me/irc-cases`);
    await settled(page);
    const rows = page.locator('#irc-cases-list > li');
    await expect(rows.first()).toBeVisible();
    const link = rows.first().locator('a').first();
    await expect(link).toHaveText(/^Proposal \d+$/);
    expect(await link.getAttribute('href')).toMatch(/^\/app\/irc-assignments\/\d+$/);
    await expect(rows.first().locator('.ui-badge')).toHaveText(/Declaration needed|Active|Not active/);
    await link.click();
    await page.waitForURL((u) => /^\/app\/irc-assignments\/\d+$/.test(u.pathname));
    await i1.close();
  });

  /** R-NF-03: a mailbox notice keeps its read badge beside its Mark as read button, on the right of the row. */
  test('r_nf_03_mailbox_notice_badge_sits_beside_its_action', async ({ browser }) => {
    await reviewScene(browser, 'ranked');
    const cell = suiteCell();
    const h1 = await Seat.signIn(browser, cell, DOOR.h1);
    const page = h1.page;
    await page.goto(`${cell.origin}/app/mailbox`);
    await settled(page);
    const row = page.locator('#mailbox-notice-list > li').first();
    await expect(row).toBeVisible();
    const badge = await row.locator('.ui-badge').boundingBox();
    const button = await row.locator('[data-mark-read]').boundingBox();
    const whole = await row.boundingBox();
    if (badge === null || button === null || whole === null) throw new Error('the notice row has no badge or button');
    expect(button.x - (badge.x + badge.width), 'the badge sits next to the button').toBeLessThan(24);
    expect(whole.x + whole.width - (button.x + button.width), 'the button ends the row').toBeLessThan(2);
    await h1.close();
  });
});
