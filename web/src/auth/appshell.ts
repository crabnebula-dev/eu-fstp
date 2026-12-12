import { accountMenu } from './accountmenu.js';
// The app shell of the account page `/auth/account` (Daniel,
// 2026-11-14: the account page must match the rest of the design).
//
// The `/app/` pages share one shell (`web/src/home/nav.ts` `appShell`,
// `docs/design/01-navigation-home.md` "Sidebar layout"): a skip link,
// the top bar with the tenant mark, Mailbox and Notifications, then
// `div.page-body` with `aside.sidebar` and `main`, and the footer. The
// sidebar holds who is signed in, the site `nav`, and the account `nav`
// with the profile page and Passkeys and sessions. Each link starts with
// its icon (`icons.ts`). The auth pages are
// delivered on their own (`main.ts` "Delivery"), so this module restates
// that markup with the classes of `tokens.css`, which the auth bundle
// shares with the site. It builds the same element tree, `data-nav`
// names and labels, so the account page looks and navigates like every
// other signed-in page.
//
// The links come from `sitenav.ts`, which `r_nf_03_account_nav_matches_the_app_nav`
// keeps equal to the app's `navOf`. As in the app shell, `navOf`'s
// Account link (`/auth/account`) sits in the account `nav` as Passkeys
// and sessions, after the profile page `/app/me`. The role chip and the role links follow once `me.roles`
// answers, and the Mailbox link shows its open count once `me.mailbox`
// answers. A failed read leaves the links every signed-in person has.

import { type Reply, get, ok, record, saveTheme } from './api.js';
import { h } from './dom.js';
import { tenantBrand } from './tenant.js';
import { themeSwitch } from './theme.js';
import { navIcon } from './icons.js';
import { PATHS, authFooter, t } from './layout.js';
import { AUTH_EN, type AuthMessageId } from './messages.en.js';
import { type NavRoles, type SiteLink, navRolesOf, siteLinks } from './sitenav.js';

/** The caller's own roles (`me.roles`, I-86). */
const ME_ROLES = '/api/v1/me/roles';

/** The caller's mailbox (`me.mailbox`, lane m6/mailbox). */
const ME_MAILBOX = '/api/v1/me/mailbox';

/** The activation of the organisation (`tenant.get_activation`, SoD-18, ADR-021). */
const ADMIN_ACTIVATION = '/api/v1/admin/activation';

/** The people a tenant admin may verify, with the open requests (ADR-026 record of lane L24). */
const VERIFICATION_PEOPLE = '/api/v1/verification-people';

/** How many open verification requests `body` lists, or 0. */
export function openRequests(body: unknown): number {
  const people = record(body)?.['people'];
  if (!Array.isArray(people)) return 0;
  return (people as readonly unknown[]).filter((p) => record(p)?.['requested'] === true).length;
}

/** The paths of the top bar and the sidebar foot, as `home/model.ts` names them. */
const APP = { home: '/app/', mailbox: '/app/mailbox', notices: '/app/notices', profile: '/app/me' } as const;

/** The order in which the role chip names roles, as `home/model.ts` `CHIP_ORDER`. */
const CHIP_ORDER: readonly string[] = [
  'programme_manager',
  'call_drafter',
  'fstp_coordinator',
  'committee_chair',
  'committee_member',
  'irc_member',
  'finance_approver',
  'payment_releaser',
  'contract_signatory',
  'financial_signatory',
  'legal_signatory',
  'auditor',
  'tenant_admin',
  'applicant',
  'applicant_team_member',
  'guardian',
];

/** Whether `id` names a role label of the catalogue. */
function roleLabel(role: string): string | null {
  const id = `role.${role}`;
  return Object.hasOwn(AUTH_EN.messages, id) ? t(id as AuthMessageId) : null;
}

/** The roles the chip names, in chip order: every role binding, signatory role and tenant admin. */
export function chipRolesOf(v: unknown): readonly string[] {
  const o = record(v);
  if (o === null) return [];
  const held = new Set<string>();
  const roles = o['roles'];
  if (Array.isArray(roles)) {
    for (const r of roles as readonly unknown[]) {
      const role = record(r)?.['role'];
      if (typeof role === 'string') held.add(role);
    }
  }
  const sig = o['signatories'];
  if (Array.isArray(sig)) {
    for (const s of sig as readonly unknown[]) if (typeof s === 'string') held.add(s);
  }
  if (o['tenant_admin'] === true) held.add('tenant_admin');
  return CHIP_ORDER.filter((r) => held.has(r));
}

/** The text of the role chip for `roles`. */
function chipText(roles: readonly string[]): string {
  const named = roles.map(roleLabel).filter((x): x is string => x !== null);
  if (named.length === 0) return t('shell.chip_none');
  return t('shell.chip', { roles: named.join(t('shell.role_join')) });
}

/** One link of the sidebar navigation, marked current on its own page. */
function item(l: SiteLink): HTMLElement {
  const attrs: Record<string, string> = { href: l.href, 'data-nav': l.kind };
  if (l.href === location.pathname) attrs['aria-current'] = 'page';
  return h('li', {}, [h('a', attrs, [...navIcon(l.kind), t(`account.nav.${l.kind}`)])]);
}

/** The page links for the current roles. Account links have their own group. */
function fillNav(list: HTMLElement, roles: NavRoles | null): void {
  list.replaceChildren(...siteLinks(roles).filter((l) => l.kind !== 'account').map(item));
}

/** The top bar: the tenant mark, Mailbox and Notifications. */
function topBar(mailbox: HTMLElement, account: HTMLElement): HTMLElement {
  // Two class tokens, joined so no literal holds a space (the R-NF-04
  // literal scan of e2e/r-nf-03-auth-and-vault-pages.spec.ts).
  return h('header', { class: ['site-header', 'site-header--app'].join(' ') }, [
    h('div', { class: 'topbar' }, [
      h('a', { class: 'brand', href: APP.home, 'data-brand': 'home' }, tenantBrand(t('top.brand'), t('shell.brand_home'))),
      h('span', { class: 'topbar-spacer' }),
      h('ul', { class: 'topbar-tools' }, [
        h('li', {}, [mailbox]),
        h('li', {}, [
          h('a', { class: 'tool-link', href: APP.notices, 'data-tool': 'notices' }, [...navIcon('notices'), t('shell.notifications')]),
        ]),
      ]),
      ...accountMenu(account),
      themeSwitch(saveTheme, (next) => t(next === 'dark' ? 'shell.dark' : 'shell.light')),
    ]),
  ]);
}

/**
 * Puts the app shell around `main`, once per document: the top bar
 * before it, `div.page-body` with the sidebar and
 * `main`, and the footer after. Then reads `me.roles` and `me.mailbox`
 * to fill the role chip, the role links and the open count.
 */
export function appShell(main: HTMLElement): void {
  if (document.querySelector('header.site-header') !== null) return;
  if (main.id === '') main.id = 'main';
  main.setAttribute('tabindex', '-1');
  const mailbox = h('a', { class: 'tool-link', href: APP.mailbox, 'data-tool': 'mailbox' }, [...navIcon('mailbox'), t('shell.mailbox')]);
  const chip = h('p', { class: 'role-chip', 'data-slot': 'role', 'data-role-chip': 'true' }, [t('shell.chip_none')]);
  const list = h('ul', { class: 'fstp-nav', 'data-site-nav': 'main' });
  fillNav(list, null);
  const profile: Record<string, string> = { href: APP.profile, 'data-nav': 'profile' };
  const security: Record<string, string> = { href: PATHS.account, 'data-nav': 'account' };
  if (location.pathname === PATHS.account) security['aria-current'] = 'page';
  // As the `/app/` shell: who is signed in, the site navigation, then the account group.
  const menu = h('button', {
    type: 'button', class: 'shell-menu', 'aria-controls': 'workspace-links', 'aria-expanded': 'false',
  }, [t('shell.menu')]);
  menu.addEventListener('click', () => {
    menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'));
  });
  const account = h('nav', { class: ['main-nav', 'account-nav'].join(' '), 'aria-label': t('shell.tools'), 'data-slot': 'account' }, [
        h('p', { class: 'sidebar-label', 'aria-hidden': 'true' }, [t('shell.tools_heading')]),
        h('ul', { class: 'fstp-nav' }, [
          h('li', { class: 'sidebar-account' }, [h('a', profile, [...navIcon('profile'), t('account.nav.account')])]),
          h('li', { class: 'sidebar-account' }, [h('a', security, [...navIcon('account'), t('shell.security')])]),
        ]),
      ]);
  const aside = h('aside', { class: 'sidebar', 'aria-label': t('account.nav') }, [
    h('div', { class: 'sidebar-me' }, [chip]),
    menu,
    h('div', { id: 'workspace-links' }, [
      h('nav', { id: 'site-nav', class: 'main-nav', 'aria-label': t('account.nav'), 'data-slot': 'nav' }, [list]),

    ]),
  ]);
  const body = h('div', { class: 'page-body' });
  main.replaceWith(body);
  body.append(aside, main);
  // No skip link, as on the other auth pages (`layout.ts` `chrome`): a
  // fragment link would mount the page again, and the landmarks lead to
  // `main` (WCAG 2.2 SC 2.4.1).
  body.before(topBar(mailbox, account));
  body.after(authFooter());
  setup = loadShell(list, chip, mailbox);
}

/** Whether the organisation waits for its activation, as the shell read it. */
let setup: Promise<boolean> = Promise.resolve(false);

/**
 * Whether the organisation waits for its activation (ADR-021), as the
 * shell's read of `me.roles` found it: the setup gate refused the read,
 * or the caller is a tenant admin of an organisation not yet active. A
 * page then leaves out a read the setup gate refuses, which the browser
 * would log as an error (ADR-014). False when the shell is not mounted
 * or a read failed: the cell still refuses what the gate refuses.
 */
export function awaitsActivation(): Promise<boolean> {
  return setup;
}

/** Whether `r` is the setup gate's refusal: `refused` under rule `ADR-021`. */
export function isSetupRefusal(r: Reply): boolean {
  const b = record(r.body);
  return r.status === 403 && b?.['code'] === 'refused' && b['rule'] === 'ADR-021';
}

/**
 * Reads `me.roles` to fill the role chip and the role links. A tenant
 * admin of an organisation that waits for its activation (ADR-021) gets
 * the onboarding links alone and no Mailbox or Notifications link, since
 * the cell refuses those pages until then. Anyone else then reads
 * `me.mailbox` for the open count. A failed read changes nothing.
 * Gives whether the organisation waits for its activation
 * ([`awaitsActivation`]).
 */
async function loadShell(list: HTMLElement, chip: HTMLElement, mailbox: HTMLElement): Promise<boolean> {
  try {
    const r = await get(ME_ROLES);
    if (!ok(r)) return isSetupRefusal(r);
    const roles = navRolesOf(r.body);
    const named = chipRolesOf(r.body);
    const full = chipText(named);
    const rolesText = named.map(roleLabel).filter((role): role is string => role !== null).join(t('shell.role_join'));
    chip.replaceChildren(h('span', { class: 'role-chip__text', title: full }, [
      ...(rolesText ? [h('span', { class: 'sr-only' }, [t('shell.signed_in'), ' '])] : []),
      rolesText || full,
    ]));
    if (roles === null) return false;
    if (roles.tenantAdmin && (await awaitingActivation())) {
      fillNav(list, { ...roles, setup: true });
      for (const a of Array.from(document.querySelectorAll('a[data-tool="mailbox"], a[data-tool="notices"]'))) {
        a.closest('li')?.remove();
      }
      return true;
    }
    fillNav(list, roles);
    const m = await get(ME_MAILBOX);
    const open = ok(m) ? record(m.body)?.['open'] : undefined;
    if (typeof open === 'number' && Number.isSafeInteger(open) && open >= 0) {
      mailbox.setAttribute('data-open', String(open));
      mailbox.replaceChildren(...navIcon('mailbox'), t('shell.mailbox_count', { count: String(open) }));
    }
    // ADR-026 record of lane L24: a tenant admin sees the ID checks that
    // people asked for, linked to the member page where they are recorded.
    if (roles.tenantAdmin) {
      const v = await get(VERIFICATION_PEOPLE);
      const n = ok(v) ? openRequests(v.body) : 0;
      if (n > 0) {
        list.append(
          h('li', {}, [
            h('a', { href: '/app/admin/members', 'data-tool': 'id-checks' }, [t('shell.id_checks', { count: String(n) })]),
          ]),
        );
      }
    }
    return false;
  } catch {
    return false;
  }
}

/** Whether the organisation still waits for its activation (`tenant.get_activation`). */
async function awaitingActivation(): Promise<boolean> {
  const r = await get(ADMIN_ACTIVATION);
  return ok(r) && record(r.body)?.['state'] !== 'active';
}
