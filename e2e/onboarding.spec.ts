/**
 * Tenant onboarding in the cell, through the browser (design sections
 * 2.2 J0, 3.5 and 8.7 `onboarding`).
 *
 * R-TN-01: new tenants are set up through a guided onboarding flow. Each
 * step validates before the next opens, and the tenant can save and
 * return at any point (`programme-creator.md`). The flow asks one
 * question per screen, and each step saves at its last question. SoD-07:
 * at least two tenant admins. R-LG-03: inviting a tenant admin and
 * changing a tenant setting are high-risk, so each needs a fresh step-up.
 * SoD-14 and SoD-15: the Administrators step validates only with a holder
 * of Financial signatory and of Legal signatory, which another tenant
 * admin grants (SoD-07). SoD-18: one tenant admin requests activation of
 * the organisation and a different one approves it. H-07: reading the
 * administrators asks the vault, so a page view reads them at most once.
 *
 * The page contract is in `creator/contract.ts`.
 */

import { expect, type Page } from '@playwright/test';
import { call, enrolByInvite, okJson, syntheticEmail, test } from './playwright.config';
import {
  API,
  APP,
  ONBOARDING_STEPS,
  ONBOARDING_UI,
  SETTING_UI,
  SIGNATORY_ROLES,
  STEPUP,
  signatoryRoleChoice,
} from './creator/contract';
import {
  answerQuestion,
  answerUntil,
  cancelStepUp,
  cellA,
  completeOnboarding,
  contrastBothThemes,
  currentQuestion,
  firstAdmin,
  footerProblems,
  grantSignatories,
  grantSignatory,
  inviteSecondAdmin,
  newPerson,
  openSignatoryTools,
  pressContinue,
  saveAdministrators,
  structureProblems,
  verifyOnIdentityPage,
  walkStepsBeforeAdministrators,
  withStepUp,
  ONBOARDING_VALUES,
} from './creator/support';

test.describe.configure({ timeout: 600_000 });

/**
 * Waits until an onboarding page has drawn itself from its reads. Until
 * then the step navigation holds no status, so a read of it sees "" for
 * every step, and the step's form may not be there yet.
 */
async function drawn(page: Page): Promise<void> {
  await expect(page.locator('main[data-ready="true"]')).toBeVisible();
}

/** The status of `step` as `GET /api/v1/admin/onboarding/{step}` answers it. */
async function apiStatus(page: Page, origin: string, step: (typeof ONBOARDING_STEPS)[number]): Promise<unknown> {
  return okJson(await call(page, origin, 'GET', API.onboardingStep(step)), `GET onboarding ${step}`)['status'];
}

test.describe('R-TN-01 onboarding', () => {
  /**
   * R-TN-01 and SoD-07: A1 answers the questions in the order of the spec
   * table. Each step opens only once the one before validated. A2 joins
   * as the second verified admin, and onboarding completes.
   */
  test('r_tn_01_onboarding_walks_every_step_in_order_and_completes', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1, a1Account } = await firstAdmin(person, control);
    const page = a1.page;
    await page.goto(origin + APP.onboardingSummary);
    await drawn(page);
    await expect(page.locator('#onboarding-steps [data-stage]')).toHaveCount(6);
    await page.locator('#summary-continue').click();
    expect(await currentQuestion(page), 'the summary resumes at the invitation').toBe('invite');
    const { a2 } = await inviteSecondAdmin(person, control, a1);
    await walkStepsBeforeAdministrators(page, origin);
    // SoD-07, SoD-14, SoD-15: A2 grants both signatory roles to A1.
    await grantSignatories(a2, origin, a1Account);
    await completeOnboarding(page, origin);
    for (const step of ONBOARDING_STEPS) {
      expect(await apiStatus(page, origin, step), `${step} after completion`).toBe('validated');
    }
  });

  /**
   * R-TN-01: a later step opened directly sends the person to the first
   * open question and offers no form of its own. A required answer keeps
   * its question open. Answers live in page memory until their step is
   * saved, so a reload before the save resumes at the first unanswered
   * question, and a saved answer is there on return.
   */
  test('r_tn_01_a_later_step_stays_locked_until_the_earlier_one_validates', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;

    await page.goto(`${origin}${APP.onboarding('identity')}`);
    await expect(page).toHaveURL(origin + APP.question('name'));
    expect(await currentQuestion(page)).toBe('name');
    expect(await apiStatus(page, origin, 'identity')).toBe('locked');

    await expect(page.locator('[name="legal_name"]'), 'the input has focus').toBeFocused();
    await page.locator(ONBOARDING_UI.save).click();
    await expect(page.locator('#onboarding-outcome')).toHaveAttribute('data-outcome', 'required');
    expect(await currentQuestion(page)).toBe('name');

    for (const q of ['name', 'address', 'privacy']) {
      await answerQuestion(page, q);
      await pressContinue(page, q);
    }
    expect(await currentQuestion(page)).toBe('signers');
    await page.reload();
    expect(await currentQuestion(page), 'unsaved answers are not kept across a reload').toBe('name');
    await expect(page.locator('[name="legal_name"]')).toHaveValue('');
    expect(await apiStatus(page, origin, 'agreements')).toBe('locked');

    await answerUntil(page, 'agreed');
    expect(await apiStatus(page, origin, 'organisation')).toBe('validated');
    await page.locator('#onboarding-back').click();
    expect(await currentQuestion(page)).toBe('signers');
    await page.goto(origin + APP.question('privacy'));
    await expect(page.locator('[name="data_protection_contact"]')).toHaveValue(ONBOARDING_VALUES.dataProtectionContact);
    await page.locator('[name="data_protection_contact"]').fill('updated-contact@e2e.invalid');
    await pressContinue(page, 'privacy');
    await pressContinue(page, 'signers');
    expect(await currentQuestion(page)).toBe('agreed');
    await page.goto(origin + APP.question('privacy'));
    await expect(page.locator('[name="data_protection_contact"]')).toHaveValue('updated-contact@e2e.invalid');
  });

  /**
   * SoD-07: onboarding completes only with two verified tenant admins. The
   * Administrators step fails with one, and so does completion while the
   * second admin has not verified identity (Q2, interim).
   */
  test('sod07_onboarding_completes_only_with_two_verified_admins', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1, a1Account } = await firstAdmin(person, control);
    const page = a1.page;
    await walkStepsBeforeAdministrators(page, origin);

    await saveAdministrators(page, origin, 'too_few_admins');
    expect(await currentQuestion(page), 'the failure returns to the first question of the step').toBe('financial');
    await page.goto(origin + APP.stage('review'));
    await expect(page.locator(ONBOARDING_UI.complete)).toBeDisabled();
    const refusedCompletion = async (): Promise<void> => {
      const refusal = await call(page, origin, 'POST', '/api/v1/admin/onboarding/complete', {});
      expect(refusal.status).toBe(403);
      expect(JSON.parse(refusal.body)).toMatchObject({ code: 'refused', rule: 'SoD-07' });
      expect(okJson(await call(page, origin, 'GET', API.activation), 'activation').onboarding_complete).toBe(false);
    };
    await refusedCompletion();

    // A2 enrols but has not verified identity yet.
    const email = syntheticEmail('a2');
    await page.goto(origin + APP.question('invite'));
    await page.locator(ONBOARDING_UI.adminInviteEmail).fill(email);
    await withStepUp(page, page.locator(ONBOARDING_UI.adminInviteSubmit));
    const a2 = await newPerson(person, email);
    await enrolByInvite(a2.page, origin, (await control.newest(email, 'admin_invitation')).link);
    await grantSignatories(a2, origin, a1Account);
    await saveAdministrators(page, origin, 'validated');
    for (const step of ONBOARDING_STEPS) expect(await apiStatus(page, origin, step)).toBe('validated');
    await refusedCompletion();
    await verifyOnIdentityPage(a2, control, origin);
    await completeOnboarding(page, origin);
  });

  /**
   * SoD-14, SoD-15, SoD-07 and SoD-18 through the pages. With two verified
   * admins and no signatory, the Administrators step names the role still
   * missing and does not validate, and an activation request is refused.
   * A1 is never offered as a holder for A1, and A1 cannot grant a role to
   * A1 by number, so A2 grants both. Completing onboarding does not
   * activate the organisation. A1 requests activation, A1's own approval
   * is refused, and A2's approval activates it.
   */
  test('sod14_sod18_signatories_block_the_administrators_step_and_activation_needs_a_second_admin', async ({
    person,
    request,
  }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1, a1Account } = await firstAdmin(person, control);
    const page = a1.page;
    await walkStepsBeforeAdministrators(page, origin);
    const { a2, a2Account } = await inviteSecondAdmin(person, control, a1);
    const alert = page.locator(ONBOARDING_UI.alert).first();
    const activation = async (p: Page): Promise<Record<string, unknown>> => {
      return okJson(await call(p, origin, 'GET', API.activation), 'GET activation');
    };
    const holders = async (p: Page): Promise<unknown> => {
      return okJson(await call(p, origin, 'GET', API.signatories), 'GET signatories')['signatories'];
    };

    // SoD-07: the question offers A2 and never A1 as a holder for A1.
    await page.goto(origin + APP.question('financial'));
    expect(await currentQuestion(page)).toBe('financial');
    const offered = page.locator('#onboarding-form input[name="signatory"]');
    await expect(offered).toHaveCount(1);
    await expect(offered).toHaveValue(a2Account);

    // SoD-14, SoD-15: two verified admins but no signatory, so the step is blocked.
    await saveAdministrators(page, origin, 'no_financial_signatory');
    expect(await currentQuestion(page)).toBe('financial');
    expect(await apiStatus(page, origin, 'administrators')).not.toBe('validated');

    // SoD-14: an activation request without a Financial signatory is refused.
    await page.goto(origin + APP.stage('review'));
    await expect(page.locator(ONBOARDING_UI.activationState)).toHaveAttribute('data-state', 'not_requested');
    await expect(page.locator(ONBOARDING_UI.activationMissing)).toBeVisible();
    await expect(page.locator(ONBOARDING_UI.activationRequest)).toBeDisabled();
    expect((await call(page, origin, 'POST', API.activation, {})).body).toContain('SoD-14');
    expect((await activation(page))['state']).toBe('not_requested');

    // SoD-07: A1 cannot grant a signatory role to A1, and no step-up begins.
    await openSignatoryTools(page, origin);
    await expect(page.locator(ONBOARDING_UI.signatoryAccount).locator(`option[value="${a1Account}"]`)).toHaveCount(0);
    await page.locator('#signatory-account-other').fill(a1Account);
    await page.locator(signatoryRoleChoice('financial_signatory')).check();
    await page.locator(ONBOARDING_UI.signatoryGrant).click();
    await expect(alert).toHaveAttribute('data-rule', 'SoD-07');
    await expect(page.locator(STEPUP.dialog)).toBeHidden();
    expect(await holders(page), 'SoD-07: the self-grant bound nothing').toEqual([]);

    // SoD-15: with only a Financial signatory, the failure returns to the legal question.
    await grantSignatory(a2, origin, a1Account, 'financial_signatory');
    await page.goto(origin + APP.question('financial'));
    await expect(page.locator('#question-holders')).toContainText('Financial signatory');
    await saveAdministrators(page, origin, 'no_legal_signatory');
    expect(await currentQuestion(page)).toBe('legal');
    await grantSignatory(a2, origin, a1Account, 'legal_signatory');
    await completeOnboarding(page, origin);
    expect(await apiStatus(page, origin, 'administrators')).toBe('validated');

    // SoD-18: completing onboarding does not activate the organisation.
    await page.goto(origin + APP.stage('review'));
    const state = page.locator(ONBOARDING_UI.activationState);
    await expect(state).toHaveAttribute('data-state', 'not_requested');
    expect((await activation(page))['state']).toBe('not_requested');
    await page.locator(ONBOARDING_UI.activationRequest).click();
    await expect(state).toHaveAttribute('data-state', 'requested');

    // SoD-18: A1 requested activation, so A1's approval is refused.
    await expect(page.locator(ONBOARDING_UI.activationApprove)).toBeDisabled();
    const approval = { request: (await activation(page))['request'] };
    expect((await call(page, origin, 'POST', API.activation + '/approval', approval)).body).toContain('SoD-18');
    await page.reload();
    await expect(state).toHaveAttribute('data-state', 'requested');
    const requested = await activation(page);
    expect(requested['state']).toBe('requested');
    expect(requested['requested_by']).toBe(a1Account);
    expect(requested['approved_by']).toBeNull();

    // SoD-18: A2, a second tenant admin, approves, and the organisation is active.
    await a2.page.goto(origin + APP.stage('review'));
    const a2State = a2.page.locator(ONBOARDING_UI.activationState);
    await expect(a2State).toHaveAttribute('data-state', 'requested');
    await a2.page.locator(ONBOARDING_UI.activationApprove).click();
    await expect(a2State).toHaveAttribute('data-state', 'active');
    const active = await activation(a2.page);
    expect(active['state']).toBe('active');
    expect(active['requested_by']).toBe(a1Account);
    expect(active['approved_by']).toBe(a2Account);
  });

  /**
   * SoD-14, SoD-07, R-LG-03: the signatory question grants the chosen
   * co-administrator the role with a step-up, then moves on.
   */
  test('sod14_the_signatory_question_grants_the_chosen_administrator', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    await walkStepsBeforeAdministrators(page, origin);
    const { a2Account } = await inviteSecondAdmin(person, control, a1);
    await page.goto(origin + APP.question('financial'));
    expect(await currentQuestion(page)).toBe('financial');
    await page.locator(`#onboarding-form input[name="signatory"][value="${a2Account}"]`).check();
    await withStepUp(page, page.locator(ONBOARDING_UI.save));
    expect(await currentQuestion(page)).toBe('legal');
    const held = okJson(await call(page, origin, 'GET', API.signatories), 'GET signatories')['signatories'];
    expect(held).toEqual([expect.objectContaining({ account: a2Account, role: 'financial_signatory' })]);
  });

  /**
   * R-LG-03: inviting a tenant admin grants tenant admin, so it is
   * high-risk (`authentication.md`). A cancelled step-up sends no
   * invitation, and a completed one does.
   */
  test('r_lg_03_inviting_a_tenant_admin_needs_step_up', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    const email = syntheticEmail('a2');
    await page.goto(origin + APP.question('invite'));
    await page.locator(ONBOARDING_UI.adminInviteEmail).fill(email);
    await cancelStepUp(page, page.locator(ONBOARDING_UI.adminInviteSubmit));
    await expect(control.newest(email, 'admin_invitation')).rejects.toThrow(/no admin_invitation message/);

    await page.locator(ONBOARDING_UI.adminInviteEmail).fill(email);
    await withStepUp(page, page.locator(ONBOARDING_UI.adminInviteSubmit));
    await expect(page.locator('#checklist-invite-status')).toContainText(email);
    await expect(page.locator('#admin-invite-status a')).toHaveCount(0);
    expect((await control.newest(email, 'admin_invitation')).link).toContain('/auth/invite');
    await page.reload();
    await expect(page.getByText(/invitation is awaiting acceptance/i)).toBeVisible();
    await expect(page.locator(ONBOARDING_UI.adminInviteEmail)).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Continue', exact: true })).toBeVisible();
    await pressContinue(page, 'invite');
    expect(await currentQuestion(page)).toBe('name');
  });

  /**
   * R-LG-03: every tenant setting change is high-risk (design section
   * 3.5, interim strict reading). P-69, the template licence, is the
   * example: a cancelled step-up leaves it unchanged.
   */
  test('r_lg_03_changing_a_tenant_setting_needs_step_up', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    await page.goto(`${origin}${APP.setting('p69')}`);
    const current = page.locator(SETTING_UI.current);
    await expect(current).toBeVisible();
    const was = (await current.innerText()).trim();
    const next = was === 'MIT' ? 'Apache-2.0' : 'MIT';

    await page.locator(SETTING_UI.value).selectOption(next);
    await cancelStepUp(page, page.locator(SETTING_UI.save));
    await page.reload();
    await expect(page.locator(SETTING_UI.current)).toHaveText(was);

    await page.locator(SETTING_UI.value).selectOption(next);
    await withStepUp(page, page.locator(SETTING_UI.save));
    await page.reload();
    await expect(page.locator(SETTING_UI.current)).toHaveText(next);
  });

  test('a changed payment mode requires confirmation again before continuing', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    await walkStepsBeforeAdministrators(page, origin);
    await page.goto(origin + APP.onboarding('payments'));
    await expect(page).toHaveURL(origin + APP.question('platform'));
    expect(await currentQuestion(page)).toBe('platform');
    await expect(page.locator('main').getByRole('radio')).toHaveCount(0);
    // Another administrator changed this high-risk setting after the original save.
    await page.route('**/api/v1/admin/settings', async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: { ...await response.json(), p20: 'execution' } });
    });
    const writes: string[] = [];
    page.on('request', (r) => { if (r.method() === 'PUT') writes.push(new URL(r.url()).pathname); });
    await cancelStepUp(page, page.locator('#onboarding-save'));
    await expect(page).toHaveURL(origin + APP.question('platform'));
    expect(writes).not.toContain(API.onboardingStep('payments'));
    expect(writes).not.toContain(API.onboardingStep('channels'));
    await withStepUp(page, page.locator('#onboarding-save'));
    await expect(page).toHaveURL(origin + APP.question('financial'));
    expect(writes.indexOf(API.onboardingStep('payments'))).toBeGreaterThan(writes.indexOf('/api/v1/admin/settings/payment-mode'));
  });

  /**
   * R-TN-01: the DNS question lists each record on its own row with its
   * name and no invented value. A check with only an overall result shows
   * one status line and no per-record pill. The one primary action is
   * "Check records" until the check passes, then "Continue".
   */
  test('r_tn_01_dns_records_show_one_status_line_and_one_action', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    await page.goto(origin + APP.question('name'));
    await answerUntil(page, 'domain');
    await page.locator('[name="sending_domain"]').fill('Not a domain');
    await page.locator(ONBOARDING_UI.save).click();
    await expect(page.locator('#onboarding-outcome')).toHaveAttribute('data-outcome', 'invalid_values');
    expect(await currentQuestion(page)).toBe('domain');
    await answerQuestion(page, 'domain');
    await pressContinue(page, 'domain');
    expect(await currentQuestion(page)).toBe('records');

    const records = page.locator('#domain-records > li[data-record]');
    expect(await records.count()).toBeGreaterThanOrEqual(2);
    await expect(page.locator('#domain-records')).not.toContainText(/Get the|Ask your/);
    await expect(page.locator('#domain-records .ui-badge')).toHaveCount(0);
    await expect(page.locator('main .ui-button--primary')).toHaveCount(1);
    await expect(page.locator(ONBOARDING_UI.save)).toHaveText('Check records');
    await expect(page.locator('main details')).toHaveCount(0);
    await expect(page.locator('#domain-share')).toHaveText('Email these instructions to a colleague');

    // A check with per-record results shows one pill per row and keeps "Check records".
    await page.route('**/api/v1/admin/onboarding/domains_and_email', async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      await route.fulfill({ response, json: { ...json, status: 'saved', outcome: 'probe_failed', dns_records: {
        spf: { status: 'found', observed: ['v=spf1 -all'] },
        dkim: { status: 'not_found', observed: [] },
        dmarc: { status: 'wrong_value', observed: ['v=DMARC1; p=none'] },
      } } });
    }, { times: 1 });
    await page.locator(ONBOARDING_UI.save).click();
    await expect(page.locator('#dns-status')).toHaveText('Records not found yet');
    await expect(page.locator('#domain-records li[data-result] .ui-badge')).toHaveCount(await page.locator('#domain-records li[data-result]').count());
    await expect(page.locator('#domain-records li[data-record="spf"] .ui-badge')).toHaveText('Found');
    await expect(page.locator(ONBOARDING_UI.save)).toHaveText('Check records');

    // The real check gives only an overall result.
    await page.locator(ONBOARDING_UI.save).click();
    await expect(page.locator('#dns-status')).toHaveText('Records found');
    await expect(page.locator('#domain-records .ui-badge'), 'an overall result has no per-record pill').toHaveCount(0);
    await expect(page.locator('main .ui-button--primary')).toHaveCount(1);
    await expect(page.locator(ONBOARDING_UI.save)).toHaveText('Continue');
    await expect(page.locator('main')).not.toContainText(/saved and validated|Check again/i);
    expect(await apiStatus(page, origin, 'domains_and_email')).toBe('validated');
    await pressContinue(page, 'records');
    expect(await currentQuestion(page)).toBe('identity');
  });

  /**
   * H-07: reading the administrators asks the vault, so one page view
   * reads them at most once, and views within a minute share the read.
   */
  test('h07_one_vault_charged_read_per_page_view', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    let reads = 0;
    page.on('request', (r) => { if (new URL(r.url()).pathname === '/api/v1/admin/admins') reads++; });
    const view = async (path: string): Promise<number> => {
      const before = reads;
      await page.goto(origin + path);
      if (path === '/app/') await expect(page.locator('main #home')).toBeVisible();
      else await drawn(page);
      await page.waitForLoadState('networkidle');
      return reads - before;
    };
    expect(await view(APP.onboardingSummary), 'the summary').toBe(1);
    expect(await view(APP.onboardingSummary), 'the summary again').toBeLessThanOrEqual(1);
    expect(await view(APP.question('invite')), 'the invitation').toBeLessThanOrEqual(1);
    expect(await view(APP.stage('review')), 'the review').toBeLessThanOrEqual(1);
    expect(await view('/app/'), 'Home').toBeLessThanOrEqual(1);
    // Navigating inside the app shares the read.
    reads = 0;
    await page.goto(origin + APP.onboardingSummary);
    await drawn(page);
    await page.locator('#summary-continue').click();
    expect(await currentQuestion(page)).toBe('invite');
    await page.locator('#onboarding-back').click();
    await drawn(page);
    await page.waitForLoadState('networkidle');
    expect(reads, 'summary, invitation and summary again').toBe(1);
  });

  /**
   * H-07: a limited read shows one calm line with Try again in place of
   * the content: no red banner and no failed card beside it.
   */
  test('h07_a_limited_read_is_one_calm_line_with_a_retry', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    for (const path of [APP.onboardingSummary, APP.question('invite')]) {
      await page.route('**/api/v1/admin/admins', (route) => route.fulfill({
        status: 429, contentType: 'application/json', body: JSON.stringify({ code: 'rate_limited', rule: 'H-07' }),
      }), { times: 1 });
      await page.goto(origin + path);
      const failed = page.locator('main [data-load-failed]');
      await expect(failed).toHaveCount(1);
      await expect(failed).toContainText('Too many identity checks in the last minute. Try again in a minute.');
      await expect(page.locator(ONBOARDING_UI.alert)).toHaveText('');
      await expect(page.locator('main .ui-callout--error')).toHaveCount(0);
      await expect(page.locator('main')).not.toContainText('This part did not load');
      await failed.locator('[data-retry]').click();
      await drawn(page);
      await expect(page.locator('main [data-load-failed]')).toHaveCount(0);
    }
  });

  /**
   * R-NF-03 (in-house checks of design section 8.7): every onboarding
   * page state has structure, named controls and AA contrast in light
   * and dark, and at most one primary action.
   */
  test('r_nf_03_onboarding_pages_have_structure_names_and_contrast', async ({ person, request }) => {
    const problems: string[] = [];
    await eachOnboardingPage(person, request, async (page, label) => {
      problems.push(...(await structureProblems(page, label)), ...(await contrastBothThemes(page, label)));
      const primaries = await page.locator('main .ui-button--primary:visible').count();
      if (primaries > 1) problems.push(`${label}: ${primaries} primary actions`);
    });
    expect(problems).toEqual([]);
  });

  /**
   * R-WL-04 and P-68, with the I-69 seam: every onboarding page shows the
   * privacy notice, the accessibility statement, the platform attribution
   * and, for the tenant admin, the Data Act information.
   */
  test('r_wl_04_every_onboarding_page_shows_the_mandatory_footer', async ({ person, request }) => {
    const problems: string[] = [];
    await eachOnboardingPage(person, request, async (page, label) => {
      problems.push(...(await footerProblems(page, label, true)));
    });
    expect(problems).toEqual([]);
  });

  /** R-NF-03: the Organisation questions complete by keyboard alone; Enter submits. */
  test('r_nf_03_an_onboarding_step_completes_by_keyboard_alone', async ({ person, request }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    await page.goto(origin + APP.question('name'));
    await expect(page.locator('[name="legal_name"]')).toBeFocused();
    await page.keyboard.type('Example organisation');
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(origin + APP.question('address'));
    await expect(page.locator('[name="address"]')).toBeFocused();
    await page.keyboard.type('24 Example Street');
    await page.keyboard.press('Tab');
    await expect(page.locator(ONBOARDING_UI.save)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(origin + APP.question('privacy'));
    await expect(page.locator('[name="data_protection_contact"]')).toBeFocused();
    await page.keyboard.type(ONBOARDING_VALUES.dataProtectionContact);
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(origin + APP.question('signers'));
    await expect(page.locator('input[type="checkbox"][name="signatories"]').first()).toBeFocused();
    await expect(page.locator('input[type="checkbox"][name="signatories"]').first()).toBeChecked();
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(origin + APP.question('agreed'));
  });

  /**
   * P-32, B-03, B-05 (design section 15.0, "Roles lane questions",
   * 2026-11-06): the Channels step sends no value for Matrix or WhatsApp
   * and still validates.
   */
  test('p32_channels_step_offers_email_and_sends_no_other_channel', async ({
    person,
    request,
  }) => {
    const control = cellA(request);
    const origin = control.cell.origin;
    const { a1 } = await firstAdmin(person, control);
    const page = a1.page;
    const sent = page.waitForRequest((r) => r.method() === 'PUT' && new URL(r.url()).pathname === API.onboardingStep('channels'));
    await walkStepsBeforeAdministrators(page, origin);
    const body = (await sent).postDataJSON() as { values?: unknown };
    expect(body.values, 'no Matrix or WhatsApp value goes out').toEqual({ matrix_homeserver: null, whatsapp: false });
  });
});

/**
 * Visits every onboarding page state and runs `check` on each: the
 * identity page, a locked step's redirect, the invitation and its step-up
 * dialog, each question before it is answered, the review and the
 * summary.
 */
async function eachOnboardingPage(
  person: () => Promise<Page>,
  request: Parameters<typeof cellA>[0],
  check: (page: Page, label: string) => Promise<void>,
): Promise<void> {
  const control = cellA(request);
  const origin = control.cell.origin;
  const { a1 } = await firstAdmin(person, control);
  const page = a1.page;
  // Each check runs on the page drawn from its reads, so it sees every
  // control rather than the frame before the reads answered.
  await page.goto(`${origin}${APP.identity}`);
  await drawn(page);
  await check(page, 'identity');
  await page.goto(`${origin}${APP.onboarding('channels')}`);
  await drawn(page);
  await check(page, 'locked step');
  await page.goto(origin + APP.question('invite'));
  await drawn(page);
  await check(page, 'invite');
  await page.locator(ONBOARDING_UI.adminInviteEmail).fill(syntheticEmail('a2'));
  await page.locator(ONBOARDING_UI.adminInviteSubmit).click();
  await expect(page.locator(STEPUP.dialog)).toBeVisible();
  await check(page, 'admin invitation step-up dialog');
  await page.keyboard.press('Escape');
  await page.goto(origin + APP.question('name'));
  for (let i = 0; i < 20; i++) {
    const q = await currentQuestion(page);
    if (q === null) break;
    await check(page, q);
    await answerQuestion(page, q);
    if (q === 'records') {
      await page.locator(ONBOARDING_UI.save).click();
      await expect(page.locator('#dns-status')).toHaveText('Records found');
      await check(page, 'records checked');
    }
    await pressContinue(page, q);
    if (q === 'legal') break;
  }
  for (const stage of ['review']) {
    await page.goto(origin + APP.stage(stage)); await drawn(page); await check(page, stage);
  }
  await page.goto(`${origin}${APP.onboardingSummary}`);
  await drawn(page);
  await check(page, 'summary');
}
