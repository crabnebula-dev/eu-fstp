/**
 * Review reproducer (lane m4/site, independent review of 2026-11-04;
 * issue #100).
 *
 * r_ev_01_note_3_review_board_summary_counts_every_selected_proposal: the
 * call board heads its table with "Proposals selected for Stage 2: N"
 * (`stage1-close` prototype). A selected proposal keeps counting once it
 * moves on, so on the ranked scene every proposal the seed reports as
 * RANKED passed stage 1, its row says so, and the summary counts each of
 * them (R-EV-01, NOTE 3). The expectation comes from the seed, not from
 * the page.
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

  /** R-EV-01, NOTE 3: the selected count equals the RANKED proposals the seed reports, each with a recorded pass. */
  test('r_ev_01_note_3_review_board_summary_counts_every_selected_proposal', async ({ person, request }) => {
    const seeded = await seed(request, 'ranked');
    const { s } = seeded;
    const ranked = Object.values(s.proposals)
      .filter((p) => p.state === 'RANKED')
      .map((p) => p.id)
      .sort();
    expect(ranked.length, 'the ranked scene seeds RANKED proposals').toBeGreaterThan(0);
    const page = await enrolToHome(person, seeded.cell.origin, s.people.c1.invite_url);
    await page.locator('#home-work a[data-work="board"]').first().click();
    await page.waitForURL((u) => u.pathname === `/app/calls/${s.call}/board`);
    await expect(page.locator('#board-summary')).toBeVisible();
    for (const id of ranked) {
      await expect(page.locator(`#board-table tr[data-proposal="${id}"]`), `the row of ${id}`).toHaveAttribute(
        'data-stage1-passed',
        'true',
      );
    }
    const summary = (await page.locator('#board-summary').innerText()).trim();
    const m = /selected for Stage 2: (\d+)/.exec(summary);
    expect(m, `the summary names a selected count: "${summary}"`).not.toBeNull();
    expect(Number(m?.[1] ?? '-1'), `"${summary}" against the RANKED proposals ${ranked.join(', ')}`).toBe(ranked.length);
  });
});
