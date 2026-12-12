// The page shell of every `/app/` page: the skip link, the top bar and
// the sidebar with the site navigation (R-NF-03, R-NF-04; M4 design
// section 3.9 "Shell"; `docs/design/01-navigation-home.md` "Sidebar
// layout" and "Layout and routing contract", approved by Daniel on
// 2026-11-01).
//
// Source order: skip link, top bar (`header`), then `div.page-body` with
// `aside.sidebar` and the page's `main`. The frames of the feature pages
// pass their `main` to `appShell` and put the footer after it. A page
// renders only its main content and never builds the shell itself.
//
// - Top bar: the tenant mark, which links to the home page, a spacer,
//   Mailbox with its open count, Notifications and the theme toggle.
//   Help has no page in this release, so it is left out.
// - Sidebar, top to bottom: who is signed in ("Signed in as ...")
//   beside a default avatar, then `nav` with every page the caller may
//   open without an id (`model.ts` `navOf`), then the `nav` "Account
//   tools", drawn like it: the profile page `/app/me` and the page of
//   passkeys and sessions (`/auth/account`, `navOf`'s Account link).
//   Pages that need an id are listed on the home page.
// - The masquerade banner of the design is a synthetic role preview
//   that is not built yet, so this shell has no slot for it.
// - Sign out has no route of its own: the page of passkeys and sessions
//   ends the current session.
// - `nav a[data-nav="account"]` opens `/auth/account` and is reached
//   by Tab (the e2e contracts of `e2e/playwright.config.ts`
//   `expectSignedIn` and `e2e/navigation/support.ts`), and
//   `aside a[data-nav="profile"]` opens `/app/me`.
//
// Each link has `data-nav` naming it, and the current page's link has
// `aria-current="page"`. Four rows reserve space while roles load.
// The resolved roles determine the page links. Payment review work can
// add Operations later. Account links remain available throughout.

import { type Child, h } from "../core/dom.js";
import { type I18n, type Label, createI18n } from "../core/i18n.js";
import { accountMenu } from "../auth/accountmenu.js";
import { loginPathFor } from "../auth/next.js";
import { BRAND_MARK, BRAND_NAME, fillBrand } from "../auth/tenant.js";
import { button } from "../ui/button.js";
import { themeSwitch } from "../auth/theme.js";
import { navIcon } from "../auth/icons.js";
import { HOME_LABELS } from "./messages.en.js";
import { type MyRoles, type NavLink, WORK_PATHS, chipRoles, navOf } from "./model.js";
import { type Theme, shellLogos } from "../shell/theme.js";

let catalogue: I18n | null = null;

/** Whether the caller has payment lines to review (R-PR-08, lane m5/polish-access). */
let reviewWork = false;

/**
 * The home catalogue. Interim, pending the lead: the shell passes no
 * locale or terminology overrides yet, so the pages use English.
 */
function i18n(): I18n {
  catalogue ??= createI18n({ catalogues: [{ locale: "en", labels: HOME_LABELS, approved: {} }], locale: "en" });
  return catalogue;
}

/** The home interface string `id`. */
export function homeLabel(id: string, args?: Readonly<Record<string, string>>): Label {
  return i18n().label(id, args);
}

/** The locale of the home catalogue. */
export function homeLocale(): string {
  return i18n().locale;
}

/** The caller's roles, once the shell read them. */
let known: MyRoles | null = null;

/**
 * Whether the shell's read of the roles has answered, whatever the
 * answer. Before that, the navigation shows placeholders.
 */
let settled = false;

/** How many placeholder rows the sidebar list holds while the roles load. */
const PLACEHOLDER_ROWS = 4;

/**
 * Whether the caller is a tenant admin of an organisation that waits for
 * its activation (ADR-021). Only onboarding runs then, so the navigation
 * offers the onboarding pages alone, and the top bar has no Mailbox or
 * Notifications link.
 */
let setup = false;

/**
 * Whether the roles read said nobody is signed in, on a page that anyone
 * may open. The top bar then offers Sign in instead of the Account menu,
 * and the page has no sidebar.
 */
let signedOut = false;

/** The signed-in person's own display name, once read, or null. */
let displayName: string | null = null;

/** The tenant's name for the brand, once read, or null. */
let tenantLabel: string | null = null;

/** The attribute that marks the link list of a site navigation. */
const LIST = "data-site-nav";

/** The attribute that marks the role chip of a sidebar. */
const CHIP = "data-role-chip";

/** The path of the current page, or `""` outside a browser. */
function here(): string {
  return typeof location === "object" && location !== null ? location.pathname : "";
}

/** One link of the navigation, marked current on its own page. */
function item(l: NavLink, current: string): HTMLElement {
  const attrs: Record<string, string> = { href: l.href, "data-nav": l.kind };
  if (l.href === current || (l.kind === "home" && current === "/app")) {
    attrs["aria-current"] = "page";
  }
  if (l.kind === "onboarding" && current.startsWith("/app/admin/onboarding/") && current !== l.href) {
    attrs["aria-current"] = "location";
  }
  return h("li", l.kind === "account" ? { class: "sidebar-account" } : {}, [h("a", attrs, [...navIcon(l.kind), homeLabel(l.label)])]);
}

/** The profile page `/app/me` (`docs/design/06-profile-page.md`). */
const PROFILE = "/app/me";

/**
 * The links of the navigation for `roles`: the sidebar list, Account
 * apart, and the top bar link to the M3 page of passkeys and sessions,
 * which is `navOf`'s Account link.
 */
function links(roles: MyRoles | null): { readonly main: HTMLElement[]; readonly tools: HTMLElement[] } {
  const current = here();
  const all = navOf(roles, reviewWork, setup);
  return {
    main: settled ? all.filter((l) => l.kind !== "account").map((l) => item(l, current)) : placeholderRows(),
    tools: all
      .filter((l) => l.kind === "account")
      .map((l) => {
        const attrs: Record<string, string> = { href: l.href, "data-nav": l.kind };
        if (l.href === current) {
          attrs["aria-current"] = "page";
        }
        return h("li", { class: "sidebar-account" }, [h("a", attrs, [...navIcon("account"), homeLabel("nav.security")])]);
      }),
  };
}

/** The rows the sidebar list holds while the roles load: hidden from assistive technology. */
function placeholderRows(): HTMLElement[] {
  return Array.from({ length: PLACEHOLDER_ROWS }, () =>
    h("li", { class: "nav-placeholder", "aria-hidden": "true" }, [h("span", { class: "ui-skeleton__line" })]),
  );
}

/** Saves a theme choice (ADR-030), once the shell installed a saver. */
let saveTheme: ((t: Theme) => Promise<boolean>) | null = null;

/**
 * Installs the saver of the theme switch (ADR-030 section 1). The shell
 * calls it once. Every top bar built after it holds the switch, so a
 * feature page or test that never loads the shell shows none.
 */
export function installThemeSwitch(save: (t: Theme) => Promise<boolean>): void {
  saveTheme = save;
}

/** Who is signed in, at the top of the sidebar: a default avatar, their name when they set one, and their roles in words. */
function accountBlock(): HTMLElement {
  return h("div", { class: "sidebar-me" }, [h("p", { class: "role-chip", "data-slot": "role", [CHIP]: true }, chipContent())]);
}

/**
 * The account group of the sidebar, under the site navigation and
 * drawn like it: the `nav` "Account tools" with the profile page and
 * the page of passkeys and sessions.
 */
function accountNav(): HTMLElement {
  const attrs: Record<string, string> = { href: PROFILE, "data-nav": "profile" };
  if (here() === PROFILE) {
    attrs["aria-current"] = "page";
  }
  return h("nav", { class: "main-nav account-nav", "aria-label": homeLabel("nav.tools_label"), "data-slot": "account" }, [
    h("p", { class: "sidebar-label", "aria-hidden": "true" }, [homeLabel("nav.tools_heading")]),
    h("ul", { class: "fstp-nav" }, [h("li", { class: "sidebar-account" }, [h("a", attrs, [...navIcon("profile"), homeLabel("nav.account")])])]),
    h("ul", { class: "fstp-nav", [LIST]: "tools" }, links(known).tools),
  ]);
}

/** The text of the role chip for `roles`. */
function chipText(roles: MyRoles | null): Label {
  const named = roles === null ? [] : chipRoles(roles);
  if (named.length === 0) {
    return homeLabel("nav.role_chip_none");
  }
  return homeLabel("nav.role_chip", {
    roles: named.map((r) => homeLabel(`role.${r}`)).join(homeLabel("nav.role_join")),
  });
}

/**
 * What the role line holds: the roles on one line, after "Signed in as"
 * for assistive technology only, with the whole sentence as its tooltip.
 * A placeholder bar while the roles load.
 */
function chipContent(): Child[] {
  if (!settled) {
    return [h("span", { class: "ui-skeleton__line", "aria-hidden": "true" })];
  }
  if (signedOut) return [];
  const named = known === null ? [] : chipRoles(known);
  const name = displayName === null ? [] : [h("span", { class: "role-chip__name", "data-me-name": "" }, [displayName])];
  if (named.length === 0) {
    return [h("span", { class: "role-chip__who" }, [...name, h("span", { class: "role-chip__text" }, [chipText(known)])])];
  }
  const roles = named.map((r) => homeLabel(`role.${r}`)).join(homeLabel("nav.role_join"));
  return [
    h("span", { class: "role-chip__who" }, [
      ...name,
      h("span", { class: "role-chip__text", title: chipText(known) }, [
        h("span", { class: "sr-only" }, [homeLabel("nav.signed_in_as"), " "]),
        roles,
      ]),
    ]),
  ];
}

/**
 * The role chip text ("Signed in as ..."), once the shell read the
 * caller's roles, or null before. Refusals name it, so a person sees
 * which roles they act in (Daniel, 2026-11-14).
 */
export function signedInAs(): Label | null {
  return known === null ? null : chipText(known);
}

/** The site navigation: a labelled `nav` landmark with its link list and Account. */
export function siteNav(): HTMLElement {
  const l = links(known);
  return h("nav", { class: "main-nav", "aria-label": homeLabel("nav.label"), "data-slot": "nav" }, [
    h("ul", { class: "fstp-nav", [LIST]: "main" }, l.main),
  ]);
}

/** The sidebar: the account block, then the site navigation. */
function sidebar(): HTMLElement {
  const menu = h("button", {
    type: "button", class: "shell-menu", "aria-controls": "workspace-links", "aria-expanded": "false",
  }, [homeLabel("nav.menu")]);
  menu.addEventListener("click", () => {
    menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") !== "true"));
  });
  return h("aside", { class: "sidebar", "aria-label": homeLabel("nav.label"), hidden: signedOut }, [
    accountBlock(), menu, h("div", { id: "workspace-links" }, [siteNav()]),
  ]);
}

/** The number of messages to act on, once the shell read it (lane m6/mailbox). */
let openCount: number | null = null;

/** The attribute that marks the mailbox link of a top bar. */
const MAILBOX = "data-tool";

/**
 * The Mailbox link of the top bar (lane m6/mailbox,
 * `docs/handoff/mailbox-design.md`), with the open count once known.
 */
function mailboxLink(): HTMLElement {
  const attrs: Record<string, string> = { class: "tool-link", href: WORK_PATHS.mailbox, [MAILBOX]: "mailbox" };
  if (here() === WORK_PATHS.mailbox) {
    attrs["aria-current"] = "page";
  }
  const a = h("a", attrs, [...navIcon("mailbox"), homeLabel("nav.mailbox")]);
  fillCount(a);
  return a;
}

function fillCount(a: Element): void {
  if (openCount === null) {
    return;
  }
  const count = String(openCount);
  a.setAttribute("data-open", count);
  a.replaceChildren(...navIcon("mailbox"), homeLabel("nav.mailbox_count", { count }));
}

/**
 * Shows `n`, the number of messages to act on, on every Mailbox link of
 * the page and of every shell built later.
 */
export function showMailboxCount(n: number): void {
  openCount = n;
  for (const a of Array.from(document.querySelectorAll(`a[${MAILBOX}="mailbox"]`))) {
    fillCount(a);
  }
}

/**
 * The tenant mark of the top bar: the tenant's logo when the shell names
 * one (ADR-030), light and dark, decorative beside the hidden link text.
 * Else the platform mark and name.
 */
function brandMark(): HTMLElement[] {
  const logos =
    typeof document === "object" && document !== null && typeof document.querySelector === "function"
      ? shellLogos(document)
      : { light: null, dark: null };
  const words = tenantLabel ?? homeLabel("nav.brand");
  const home = h("span", { class: "sr-only" }, [homeLabel("nav.brand_home")]);
  if (logos.light === null && logos.dark === null) {
    const mark = tenantLabel === null ? [h("span", { class: "brand-mark", "aria-hidden": "true", [BRAND_MARK]: "" }, ["F"])] : [];
    return [...mark, h("span", { [BRAND_NAME]: "" }, [words]), home];
  }
  const img = (src: string, mode: string): HTMLElement => h("img", { class: `brand-logo brand-logo--${mode}`, src, alt: "" });
  const images =
    logos.light !== null && logos.dark !== null
      ? [img(logos.light, "light"), img(logos.dark, "dark")]
      : [img(logos.light ?? logos.dark ?? "", "any")];
  // The logo stands for the name, which assistive technology still reads.
  return [...images, h("span", { class: "sr-only", [BRAND_NAME]: "" }, [words]), home];
}

/** The attribute that marks the top bar list of Mailbox and Notifications. */
const WORK_TOOLS = "data-work-tools";

/**
 * Mailbox and Notifications, once the roles read answered and the
 * organisation is not waiting for its activation; nothing before.
 */
function workTools(): HTMLElement[] {
  if (!settled || setup) {
    return [];
  }
  return [
    h("li", {}, [mailboxLink()]),
    h("li", {}, [
      h("a", { class: "tool-link", href: WORK_PATHS.notices, "data-tool": "notices" }, [...navIcon("notices"), homeLabel("nav.notifications")]),
    ]),
  ];
}

/** The marker of the Account menu, which Sign in replaces for a visitor. */
const ACCOUNT = "data-account-menu";

/** The marker of the Sign in link of a visitor's top bar. */
const SIGN_IN = "data-sign-in";

/** Hides or shows `el` through its `hidden` attribute. */
function hide(el: Element, hidden: boolean): void {
  if (hidden) el.setAttribute("hidden", "");
  else el.removeAttribute("hidden");
}

/** The Sign in link of a visitor's top bar: the login page, which brings them back here. */
function signInLink(): HTMLElement {
  return button({ kind: "link", variant: "primary", size: "small", href: loginPathFor(here()), label: homeLabel("nav.sign_in"), data: { [SIGN_IN]: "" } });
}

/**
 * Help, then the Account menu for a signed-in person or Sign in for a
 * visitor. The menu waits, hidden, until the roles read says which.
 */
function accountTools(): HTMLElement[] {
  const [help, user] = accountMenu(accountNav());
  if (signedOut) return [...(help === undefined ? [] : [help]), signInLink()];
  const out: HTMLElement[] = help === undefined ? [] : [help];
  if (user !== undefined) {
    user.setAttribute(ACCOUNT, "");
    hide(user, !settled);
    out.push(user);
  }
  return out;
}

/**
 * The top bar: the tenant mark that links home, then at the end
 * Mailbox, Notifications and the theme toggle.
 */
function topBar(): HTMLElement {
  return h("header", { class: "site-header site-header--app" }, [
    h("div", { class: "topbar" }, [
      h("a", { class: "brand", href: WORK_PATHS.home, "data-brand": "home" }, brandMark()),
      h("span", { class: "topbar-spacer" }),
      h("ul", { class: "topbar-tools", [WORK_TOOLS]: true }, workTools()),
      ...accountTools(),
      ...(saveTheme === null ? [] : [themeSwitch(saveTheme, (next) => homeLabel(`nav.theme.to_${next}`))]),
    ]),
  ]);
}

/**
 * The shell around `main`, in source order: the skip link, the top bar
 * and the page body with the sidebar and `main`. The skip link moves
 * focus to `main`, which takes focus from script only.
 */
export function appShell(main: HTMLElement): HTMLElement[] {
  if (main.id === "") {
    main.id = "main";
  }
  main.setAttribute("tabindex", "-1");
  const skip = h("a", { class: "skip-link", href: `#${main.id}` }, [homeLabel("nav.skip_to_main")]);
  return [skip, topBar(), h("div", { class: signedOut ? "page-body page-body--public" : "page-body" }, [sidebar(), main])];
}

/**
 * Marks that the organisation waits for its activation (ADR-021): the
 * navigation then offers the onboarding pages alone, and every top bar
 * of the page, and of every shell built later, drops its Mailbox and
 * Notifications links, whose pages the cell refuses until activation.
 * `showRoles` fills the navigation lists.
 */
export function showSetup(): void {
  setup = true;
  refresh();
}

/**
 * Fills every shell on the page from what is known now: the site
 * navigation lists, the role chips and the top bar work links.
 */
function refresh(): void {
  for (const list of Array.from(document.querySelectorAll(`ul[${LIST}="main"]`))) {
    list.replaceChildren(...links(known).main);
  }
  for (const chip of Array.from(document.querySelectorAll(`[${CHIP}]`))) {
    chip.replaceChildren(...chipContent());
  }
  for (const menu of Array.from(document.querySelectorAll(`[${ACCOUNT}]`))) {
    if (signedOut) {
      menu.replaceWith(signInLink());
    } else {
      hide(menu, !settled);
    }
  }
  if (signedOut) {
    for (const aside of Array.from(document.querySelectorAll("aside.sidebar"))) {
      hide(aside, true);
      aside.parentElement?.classList.add("page-body--public");
    }
    // The home page is closed to a visitor, and the page gate removes a
    // link to it, so the brand becomes the tenant's name or logo, unlinked.
    for (const tools of Array.from(document.querySelectorAll(`ul[${WORK_TOOLS}]`))) {
      const bar = tools.parentElement;
      if (bar === null) continue;
      const brands = Array.from(bar.children).filter((c) => c.hasAttribute("data-brand"));
      if (brands.some((b) => b.localName === "span")) continue;
      for (const b of brands) b.remove();
      bar.prepend(h("span", { class: "brand", "data-brand": "visitor" }, brandMark().slice(0, -1)));
    }
  }
  for (const list of Array.from(document.querySelectorAll(`ul[${WORK_TOOLS}]`))) {
    if ((list.children.length > 0) !== (settled && !setup)) list.replaceChildren(...workTools());
  }
}

/**
 * Nobody is signed in on a page anyone may open (`/app/invitation`,
 * `/app/connect`): the top bar offers Sign in, with no Account menu,
 * Security link or Sign out, and the page has no sidebar.
 */
export function showSignedOut(): void {
  signedOut = true;
  settled = true;
  refresh();
}

/** Shows the signed-in person's own display name at the top of every sidebar. */
export function showDisplayName(name: string | null): void {
  const v = name?.trim() ?? "";
  displayName = v === "" ? null : v;
  refresh();
}

/** Shows the tenant's name in every brand of the page, and of every top bar built later. */
export function showTenantName(name: string | null): void {
  if (name === null) return;
  tenantLabel = name;
  fillBrand(document, name);
}

/**
 * The roles read answered without roles for someone signed in: a setup
 * refusal or a failed read. The navigation then shows Home and
 * the pages anyone signed in may open, as `navOf` gives them without
 * roles, in place of its placeholders.
 */
export function showNoRoles(): void {
  signedOut = false;
  settled = true;
  refresh();
}

/**
 * Adds the role links and the role chip of `roles` to every shell on
 * the page, and to every one a frame builds later.
 */
export function showRoles(roles: MyRoles): void {
  known = roles;
  signedOut = false;
  settled = true;
  refresh();
}

/**
 * Marks that the caller has payment lines to review (R-PR-08, lane m5/polish-access), so
 * every site navigation of the page, and every one built later, links Operations for an
 * assigned reviewer who holds no Operations role.
 */
export function showReviewWork(): void {
  if (reviewWork) return;
  reviewWork = true;
  if (known === null) return;
  const destinations = navOf(known, reviewWork, setup);
  const index = destinations.findIndex((link) => link.kind === "operations");
  const operations = destinations[index];
  if (operations === undefined) return;
  const following = new Set(destinations.slice(index + 1).map((link) => link.href));
  for (const list of Array.from(document.querySelectorAll(`ul[${LIST}="main"]`))) {
    const anchors = Array.from(list.getElementsByTagName("a"));
    if (anchors.some((a) => a.getAttribute("data-nav") === operations.kind)) continue;
    const next = anchors.find((a) => following.has(a.getAttribute("href") ?? ""));
    list.insertBefore(item(operations, here()), next?.parentElement ?? null);
  }
}
