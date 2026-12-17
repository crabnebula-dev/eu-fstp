/**
 * Review reproducer (lane m4/site, independent review of 2026-11-04;
 * issue #100).
 *
 * r_ev_01_review_board_summary_counts_every_selected_proposal: the call
 * board heads its table with "Proposals selected for Stage 2: N"
 * (`stage1-close` prototype). Each row carries the recorded stage 1
 * outcome the server reports. A selected proposal keeps counting once it
 * moves on, also when it is withdrawn or falls below the cut-off, so the
 * count equals the rows with a recorded pass (R-EV-01, NOTE 3).
 *
 * Every person, proposal and value is synthetic.
 */

import { expect } from '@playwright/test';
import { test } from '../playwright.config';
import { seed } from '../review/support';
import { enrolToHome } from './contract';

test.use({ navigationTimeout: 30_000, actionTimeout: 30_000 });

test.describe('review: call board summary', () => {
  test.describe.configure({ timeout: 240_000 });

  /** R-EV-01, NOTE 3: the selected count of the board equals the rows with a recorded stage 1 pass. */
  test('r_ev_01_review_board_summary_counts_every_selected_proposal', async ({ person, request }) => {
    const seeded = await seed(request, 'ranked');
    const { s } = seeded;
    const page = await enrolToHome(person, seeded.cell.origin, s.people.c1.invite_url);
    await page.locator('#home-work a[data-work="board"]').first().click();
    await page.waitForURL((u) => u.pathname === `/app/calls/${s.call}/board`);
    await expect(page.locator('#board-summary')).toBeVisible();
    const rows = await page.locator('#board-table tr[data-state]').evaluateAll((trs) =>
      trs.map((r) => ({ state: r.getAttribute('data-state') ?? '', passed: r.getAttribute('data-stage1-passed') })),
    );
    const selected = rows.filter((r) => r.passed === 'true').length;
    expect(selected, 'the ranked scene lists proposals selected for stage 2').toBeGreaterThan(0);
    const summary = (await page.locator('#board-summary').innerText()).trim();
    const m = /selected for Stage 2: (\d+)/.exec(summary);
    expect(m, `the summary names a selected count: "${summary}"`).not.toBeNull();
    expect(Number(m?.[1] ?? '-1'), `"${summary}" against the rows ${JSON.stringify(rows)}`).toBe(selected);
  });
});
