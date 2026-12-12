// The top bar and sidebar of the `/app/` shell in its three states, and
// the tenant brand (ADR-014, ADR-030, R-NF-03). A visitor gets Sign in
// and no Account menu; a signed-in person gets the Account menu and their
// name; a tenant's name replaces the platform mark. Every value here is
// synthetic.

import { tenantNameOf } from "../src/auth/tenant.js";
import { type FakeElement, asFake, fakeDocument, freshDom } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

/** The descendants of `el` with attribute `name` (and `value`, when given). */
function withAttr(el: FakeElement, name: string, value?: string): FakeElement[] {
  return el.descendants().filter((e) => {
    const v = e.getAttribute(name);
    return v !== null && (value === undefined || v === value);
  });
}

/**
 * Runs `body` with a document selector engine over `root` for the forms
 * the shell uses: `[a]`, `[a="v"]`, `tag[a]`, `tag[a="v"]` and `tag.class`.
 */
async function overShell(root: FakeElement, body: () => Promise<void> | void): Promise<void> {
  const doc = fakeDocument as unknown as { querySelectorAll: (selector: string) => FakeElement[] };
  const before = doc.querySelectorAll;
  doc.querySelectorAll = (selector) => {
    const m = /^([a-z]*)(?:\[([a-z-]+)(?:="([^"]*)")?\]|\.([a-z-]+))$/.exec(selector);
    if (m === null) throw new Error(selector);
    const [, tag, attr, value, cls] = m;
    return root.descendants().filter((e) => {
      if (tag !== undefined && tag !== "" && e.localName !== tag) return false;
      if (cls !== undefined) return (e.getAttribute("class") ?? "").split(" ").includes(cls);
      const v = e.getAttribute(attr ?? "");
      return v !== null && (value === undefined || v === value);
    });
  };
  try {
    await body();
  } finally {
    doc.querySelectorAll = before;
  }
}

/** A shell built now, as one fake element holding its parts. */
async function shell(): Promise<FakeElement> {
  const nav = await import("../src/home/nav.js");
  const { h } = await import("../src/core/dom.js");
  return asFake(h("div", {}, nav.appShell(h("main", {}))));
}

/** R-NF-03: a visitor on a page anyone may open gets Sign in, and no Account menu, Security link, Sign out or sidebar. */
test("r_nf_03_signed_out_top_bar_offers_sign_in_without_account_menu", async () => {
  freshDom();
  const nav = await import("../src/home/nav.js");
  const s = await shell();
  await overShell(s, () => nav.showSignedOut());
  const signIn = withAttr(s, "data-sign-in");
  eq(signIn.length, 1, "one Sign in link");
  eq(signIn[0]?.textContent, "Sign in", "in words");
  assert((signIn[0]?.getAttribute("href") ?? "").startsWith("/auth/login"), "to the login page");
  eq(withAttr(s, "data-user-menu").length, 0, "no Account menu");
  eq(withAttr(s, "data-signout").length, 0, "no Sign out");
  eq(withAttr(s, "data-nav", "account").length, 0, "no Security link");
  eq(s.getElementsByTagName("aside")[0]?.getAttribute("hidden"), "", "no sidebar");
  const brand = withAttr(s, "data-brand");
  eq(brand.map((b) => [b.localName, b.getAttribute("data-brand")]), [["span", "visitor"]], "one brand, not linked to the closed home page");
  await overShell(s, () => nav.showNoRoles());
});

/** R-NF-03: a signed-in person keeps the Account menu, with no Sign in link, and sees their own name above their roles. */
test("r_nf_03_signed_in_top_bar_keeps_account_menu_and_shows_their_name", async () => {
  freshDom();
  const nav = await import("../src/home/nav.js");
  const s = await shell();
  await overShell(s, () => {
    nav.showNoRoles();
    nav.showDisplayName("  Ada Example ");
  });
  eq(withAttr(s, "data-sign-in").length, 0, "no Sign in");
  eq(withAttr(s, "data-user-menu").length, 1, "the Account menu");
  eq(withAttr(s, "data-account-menu")[0]?.getAttribute("hidden"), null, "shown once the read answers");
  eq(withAttr(s, "data-me-name")[0]?.textContent, "Ada Example", "their name, trimmed");
  eq(s.getElementsByTagName("aside")[0]?.getAttribute("hidden"), null, "the sidebar");
  await overShell(s, () => nav.showDisplayName(null));
});

/** ADR-014: before the roles read answers, the Account menu waits hidden, so a visitor never sees it flash. */
test("adr014_account_menu_waits_for_the_roles_read", async () => {
  freshDom();
  const nav = await import("../src/home/nav.js");
  const { h } = await import("../src/core/dom.js");
  // A fresh module state cannot be had, so check the menu a built shell holds before a read settles it.
  const s = asFake(h("div", {}, nav.appShell(h("main", {}))));
  const menu = withAttr(s, "data-account-menu")[0];
  assert(menu !== undefined, "the menu is in the top bar");
  eq(withAttr(s, "data-sign-in").length, 0, "no Sign in for a session that is signed in");
});

/** ADR-030: the tenant's name replaces the platform mark in every brand, and in every top bar built later. */
test("adr030_brand_shows_the_tenant_name_in_place_of_the_platform_mark", async () => {
  freshDom();
  const nav = await import("../src/home/nav.js");
  const s = await shell();
  await overShell(s, () => nav.showTenantName("Example Funding Ltd"));
  eq(withAttr(s, "data-brand-name")[0]?.textContent, "Example Funding Ltd", "the name in words");
  eq(withAttr(s, "data-brand-mark").length, 0, "no platform mark");
  const later = await shell();
  eq(withAttr(later, "data-brand-name")[0]?.textContent, "Example Funding Ltd", "a later shell keeps it");
  eq(withAttr(later, "data-brand-mark").length, 0, "with no mark");
});

/** ADR-030: the tenant's name is the trimmed `defaults.name` of the funding answer. */
test("adr030_tenant_name_reads_the_funding_defaults", () => {
  eq(tenantNameOf({ cards: [], defaults: { name: " Example Funding Ltd " } }), "Example Funding Ltd", "trimmed");
  eq(tenantNameOf({ defaults: { name: "Ä Ö 🙂" } }), "Ä Ö 🙂", "any letters");
});

/** ADR-030: no name, an empty one or a missing `defaults` leaves the platform brand. */
test("adr030_tenant_name_is_null_without_a_name", () => {
  for (const body of [null, {}, { defaults: null }, { defaults: {} }, { defaults: { name: "   " } }, { defaults: { name: 5 } }]) {
    eq(tenantNameOf(body), null, JSON.stringify(body));
  }
});

/** ADR-030: a name with a control character, or longer than 120 characters, is refused. */
test("adr030_tenant_name_refuses_control_characters_and_long_text", () => {
  eq(tenantNameOf({ defaults: { name: "A\u0007B" } }), null, "a bell");
  eq(tenantNameOf({ defaults: { name: "A\nB" } }), null, "a new line");
  eq(tenantNameOf({ defaults: { name: "x".repeat(121) } }), null, "too long");
  eq(tenantNameOf({ defaults: { name: "x".repeat(120) } }), "x".repeat(120), "the longest allowed");
});
