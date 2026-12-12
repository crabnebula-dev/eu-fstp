// The site navigation while the shell's read of the roles is open
// (ADR-014, R-NF-03): placeholders in place of links, so no link
// appears and then moves or goes away. Every value here is synthetic.

import { type FakeElement, asFake, fakeDocument, freshDom } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

/** The descendants of `el` with attribute `name` (and `value`, when given). */
function withAttr(el: FakeElement, name: string, value?: string): FakeElement[] {
  return el.descendants().filter((e) => {
    const v = e.getAttribute(name);
    return v !== null && (value === undefined || v === value);
  });
}

/** A shell built now, as one fake element holding its parts. */
async function shell(): Promise<FakeElement> {
  const nav = await import("../src/home/nav.js");
  const { h } = await import("../src/core/dom.js");
  return asFake(h("div", {}, nav.appShell(h("main", {}))));
}

/** ADR-014: before the roles read answers, the shell shows placeholders and no role or work link. */
test("adr014_navigation_holds_placeholders_until_the_roles_read_answers", async () => {
  freshDom();
  const s = await shell();
  const list = withAttr(s, "data-site-nav", "main")[0];
  assert(list !== undefined, "the sidebar list exists");
  const rows = list.children as unknown as FakeElement[];
  assert(rows.length > 0, "it holds rows");
  eq(rows.every((r) => r.getAttribute("aria-hidden") === "true"), true, "every row is hidden from assistive technology");
  eq(list.getElementsByTagName("a").length, 0, "no link yet");
  eq(withAttr(s, "data-tool").length, 0, "no Mailbox or Notifications link yet");
  eq(withAttr(s, "data-role-chip")[0]?.textContent, "", "the role line holds no words yet");
  eq(withAttr(s, "data-nav", "account").length, 1, "the page of passkeys and sessions stays linked");
  eq(withAttr(s, "data-nav", "profile").length, 1, "the profile page stays linked");
});

/** ADR-014: once the read answers without roles, a shell shows the links anyone signed in has. */
test("adr014_navigation_shows_links_once_the_roles_read_answers", async () => {
  freshDom();
  const s = await shell();
  const doc = fakeDocument as unknown as { querySelectorAll: (selector: string) => FakeElement[] };
  const before = doc.querySelectorAll;
  doc.querySelectorAll = (selector) => {
    if (selector === 'ul[data-site-nav="main"]') return withAttr(s, "data-site-nav", "main");
    if (selector === "ul[data-work-tools]") return withAttr(s, "data-work-tools");
    if (selector === "[data-role-chip]") return withAttr(s, "data-role-chip");
    if (selector === "[data-account-menu]") return withAttr(s, "data-account-menu");
    throw new Error(selector);
  };
  try {
    const nav = await import("../src/home/nav.js");
    nav.showNoRoles();
    const mailbox = withAttr(s, "data-tool", "mailbox")[0];
    assert(mailbox !== undefined, "the mounted header gained a mailbox");
    nav.showNoRoles();
    assert(mailbox === withAttr(s, "data-tool", "mailbox")[0], "a refresh retains the focused link node");
  } finally {
    doc.querySelectorAll = before;
  }
  const list = withAttr(s, "data-site-nav", "main")[0];
  assert(list !== undefined, "the sidebar list exists");
  eq(withAttr(list, "class", "nav-placeholder").length, 0, "no placeholder");
  assert(withAttr(list, "data-nav", "home").length === 1, "Home is linked");
  eq(withAttr(s, "data-tool", "mailbox").length, 1, "Mailbox is linked");
  assert((withAttr(s, "data-role-chip")[0]?.textContent ?? "") !== "", "the role line has words");
});
