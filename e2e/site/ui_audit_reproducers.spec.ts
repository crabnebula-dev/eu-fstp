/**
 * Reproducers of the UI audit of 2026-12-11 on the demo cell. Each test
 * fails before the fix it names and passes after it. People sign in at
 * the demo front door. Every person and value is synthetic.
 */

import { expect, type Page } from '@playwright/test';
import { test } from '../playwright.config';
import { suiteCell } from './contract';
import { Seat, WHO, X, chooseGrantScene, demoLink } from '../speedrun/support';

test.use({ navigationTimeout: 30_000, actionTimeout: 30_000 });

/** The box of the first element `selector` matches. */
async function box(page: Page, selector: string): Promise<{ x: number; y: number; width: number; height: number }> {
  const b = await page.locator(selector).first().boundingBox();
  if (b === null) throw new Error(`${selector} has no box`);
  return b;
}

test.describe('UI audit reproducers: operations', () => {
  test.describe.configure({ timeout: 300_000 });

  /**
   * R-RP-03: `report.programmes` admits the programme manager, the auditor
   * and the Financial signatory only. The operations page of every other
   * Operations role, and of the reviewer, never asks for it, so the cell
   * refuses nothing at load.
   */
  test('r_rp_03_operations_page_asks_report_programmes_only_of_report_readers', async ({ browser }) => {
    const cell = await chooseGrantScene(browser, 'UNDER_REVIEW');
    for (const who of [WHO.signatory, WHO.finance, WHO.releaser, WHO.reviewer]) {
      const seat = await Seat.signIn(browser, cell, who);
      const asked: string[] = [];
      const refused: string[] = [];
      seat.page.on('response', (r) => {
        const p = new URL(r.url()).pathname;
        if (p === '/api/v1/me/report-programmes') asked.push(p);
        if (p.startsWith('/api/v1/') && r.status() === 403) refused.push(p);
      });
      await seat.page.goto(`${cell.origin}/app/operations`);
      await expect(seat.page.locator('main h1').first()).toBeVisible();
      await expect(seat.page.locator('main [aria-busy="true"]')).toHaveCount(0);
      await expect(seat.page.locator('#ops-queue')).toBeVisible();
      expect(asked, `${who.source} does not ask for report programmes`).toEqual([]);
      expect(refused, `${who.source} gets no refusal at load`).toEqual([]);
      await seat.close();
    }
    // The Financial signatory still asks and gets the list.
    const f2 = await Seat.signIn(browser, cell, WHO.reportApprover);
    const answered = f2.page.waitForResponse((r) => new URL(r.url()).pathname === '/api/v1/me/report-programmes');
    await f2.page.goto(`${cell.origin}/app/operations`);
    expect((await answered).status()).toBe(200);
    await f2.close();
  });
});

test.describe('UI audit reproducers: IRC case', () => {
  test.describe.configure({ timeout: 240_000 });

  /**
   * R-AC-01: after IRC review, the IRC member's case page says in words
   * that the review is closed, with no refusal banner and no form.
   */
  test('r_ac_01_irc_case_after_irc_review_says_it_is_closed', async ({ browser }) => {
    const cell = suiteCell();
    await demoLink(browser, cell, '/demo/applicant?at=NEGOTIATION');
    const i1 = await Seat.signIn(browser, cell, /IRC member I1/);
    const page = i1.page;
    await page.goto(`${cell.origin}/app/me/irc-cases`);
    await page.locator('main a[href^="/app/irc-assignments/"]').first().click();
    await page.waitForURL((u) => /^\/app\/irc-assignments\/\d+$/.test(u.pathname));
    await expect(page.locator('#irc-closed')).toHaveText(/This independent review is closed\./);
    await expect(page.locator('[role="alert"]', { hasText: 'requirements for this action' })).toHaveCount(0);
    await expect(page.locator('#declare-submit')).toHaveCount(0);
    await expect(page.locator('#verdict-submit')).toHaveCount(0);
    await i1.close();
  });
});

test.describe('UI audit reproducers', () => {
  test.describe.configure({ timeout: 240_000 });

  /**
   * R-NF-03, I-96: the state pill of the proposal page is as wide as its
   * label, and the formal state name sits beside it on the same line.
   */
  test('i96_proposal_state_pill_fits_its_label_with_the_formal_name_beside_it', async ({ browser }) => {
    const cell = suiteCell();
    await demoLink(browser, cell, '/demo/applicant?at=NOT_SELECTED');
    const lead = await Seat.signIn(browser, cell, WHO.lead);
    const page = lead.page;
    await page.goto(`${cell.origin}/app/proposals/${X}`);
    await expect(page.locator('#proposal-state')).toHaveAttribute('data-state', 'NOT_SELECTED');
    const pill = await box(page, '#proposal-state');
    const column = await box(page, 'main h1');
    expect(pill.width, 'the pill is not stretched across the column').toBeLessThan(column.width / 2);
    const formal = await box(page, '#proposal-state ~ .state-name');
    await expect(page.locator('#proposal-state ~ .state-name')).toHaveText('NOT_SELECTED');
    expect(Math.abs(formal.y + formal.height / 2 - (pill.y + pill.height / 2)), 'the formal name is on the pill line').toBeLessThan(pill.height);
    expect(formal.x, 'the formal name follows the pill').toBeGreaterThan(pill.x + pill.width);
    await lead.close();
  });

  /**
   * R-NF-03, R-PR-08: the line review table of the assigned reviewer
   * stays inside the content column, and its Report column does not
   * wrap one word per line.
   */
  test('r_pr_08_reviewer_lines_table_stays_inside_the_column', async ({ browser }) => {
    const cell = await chooseGrantScene(browser, 'UNDER_REVIEW');
    const r1 = await Seat.signIn(browser, cell, WHO.reviewer);
    const page = r1.page;
    await page.goto(`${cell.origin}/app/operations`);
    await page.locator('ul[data-task="review"] li a').first().click();
    await page.waitForURL((u) => new RegExp(`/app/grants/${X}/payments/\\d+$`).test(u.pathname));
    await expect(page.locator('#pay-lines-table tbody tr').first()).toBeVisible();
    const column = await box(page, 'main h1');
    const table = await box(page, '#pay-lines-table');
    expect(table.x + table.width, 'the table ends inside the column').toBeLessThanOrEqual(column.x + column.width + 1);
    const report = page.locator('#pay-lines-table tbody tr').first().locator('td').last();
    const reportBox = await report.boundingBox();
    const lineHeight = await report.evaluate((e) => parseFloat(getComputedStyle(e).lineHeight));
    const words = ((await report.textContent()) ?? '').trim().split(/\s+/).length;
    if (reportBox !== null && words > 2) {
      expect(reportBox.height / lineHeight, 'the report text is not one word per line').toBeLessThan(words);
    }
    await r1.close();
  });
});
