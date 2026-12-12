// The typed components of `web/src/ui/` (ADR-014, R-NF-03): buttons,
// feedback, layout, form fields and resource lists. Each one is checked
// for its normal output, its empty or minimal input, and what it
// refuses. Two scans keep the kit the one owner of its classes and its
// colours. Every value here is synthetic.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { h } from "../src/core/dom.js";
import { createI18n } from "../src/core/i18n.js";
import { button, buttonGroup, whileBusy } from "../src/ui/button.js";
import { alertRegion, badge, banner, countBadge, emptyRow, emptyState, setStatus, statusRegion } from "../src/ui/feedback.js";
import { OTHER_VALUE, choice, errorSummary, formEl, formErrors, inlineField, onSubmit, selectField, selectOrOther, selectOrOtherValue, textArea, textField } from "../src/ui/form.js";
import { card, page, section } from "../src/ui/layout.js";
import { dataTable, factRows, keyFacts, missingValue, resourceList } from "../src/ui/list.js";
import { actionMenu, menuOrder } from "../src/ui/menu.js";
import { stepper, type StepperItem } from "../src/ui/kit.js";
import { type FakeElement, FakeElement as FakeElementClass, asFake, fakeDocument, freshDom } from "./support/fakedom.js";
import { assert, eq, test, thrown, thrownAsync } from "./support/harness.js";
import { WEB_DIR } from "./support/paths.js";

const t = createI18n({
  catalogues: [
    {
      locale: "en",
      labels: {
        save: "Save",
        cancel: "Cancel",
        open: "Open a call",
        browse: "Browse calls",
        none: "No proposals yet",
        none_why: "Proposals you start appear here.",
        name: "Name",
        name_hint: "As on your passport.",
        title: "Your proposals",
        list: "Proposals",
        problem: "There is a problem",
        actions: "Actions",
        actions_for: "Actions for Ada",
        missing: "Not set",
        members: "Members",
        member: "Name",
        roles: "Roles",
        grant: "Grant",
        end: "End the role",
        verify: "Record verification",
        unread: "1 unread",
        number: "Proposal number",
        open_grant: "Open grant",
        notice: "Saved",
      },
      approved: { "footer.privacy": "Privacy notice, approved wording." },
    },
  ],
  locale: "en",
});

/** Lets `instanceof` checks of the kit accept the fake elements. */
function fakeControls(): void {
  freshDom();
  const g = globalThis as unknown as Record<string, unknown>;
  for (const n of ["HTMLSelectElement", "HTMLFormElement", "HTMLButtonElement", "HTMLTextAreaElement", "HTMLInputElement"]) {
    g[n] = FakeElementClass;
  }
}

function classes(e: FakeElement | undefined): string[] {
  return (e?.getAttribute("class") ?? "").split(" ").filter((c) => c !== "");
}

// ---------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------

/** ADR-014: a button passes its hooks through, and its kind picks the element and the type. */
test("adr014_button_keeps_hooks_and_picks_its_element", () => {
  fakeControls();
  const submit = asFake(button({ kind: "submit", id: "plan-save", data: { "data-step": "plan" }, label: t.label("save"), variant: "primary" }));
  eq([submit.localName, submit.getAttribute("type"), submit.getAttribute("id"), submit.getAttribute("data-step")], ["button", "submit", "plan-save", "plan"], "a submit button with its hooks");
  eq(classes(submit), ["ui-button", "ui-button--primary"], "the variant class");
  eq(submit.textContent, "Save", "its words");
  const plain = asFake(button({ kind: "plain", label: t.label("cancel"), variant: "secondary", describedBy: "why" }));
  eq([plain.getAttribute("type"), plain.getAttribute("aria-describedby"), plain.hasAttribute("id")], ["button", "why", false], "a plain button, described, no id");
  const link = asFake(button({ kind: "link", href: "/app/calls", label: t.label("open"), variant: "secondary" }));
  eq(classes(asFake(button({ kind: "plain", label: t.label("cancel"), variant: "secondary", size: "small" }))), ["ui-button", "ui-button--secondary", "ui-button--small"], "a small button for a row");
  eq([link.localName, link.getAttribute("href")], ["a", "/app/calls"], "a link styled as a button");
});

/** ADR-014: a link to an unsafe URL is refused as a link and shows its words in a span. */
test("adr014_button_refuses_an_unsafe_link", () => {
  fakeControls();
  for (const href of ["javascript:alert(1)", "//evil.example/x", "data:text/html,x"]) {
    const el = asFake(button({ kind: "link", href, label: t.label("open"), variant: "primary" }));
    eq([el.localName, el.hasAttribute("href"), el.textContent], ["span", false, "Open a call"], `no link for ${href}`);
  }
});

/** ADR-014, R-NF-03: an action runs once per press, busy while it runs, and a thrown error reaches onFailure. */
test("adr014_action_button_runs_once_and_reports_a_failure", async () => {
  fakeControls();
  let runs = 0;
  let release: () => void = () => undefined;
  const failures: unknown[] = [];
  const el = button({
    kind: "action",
    label: t.label("save"),
    variant: "primary",
    onPress: () => {
      runs += 1;
      return new Promise<void>((r) => {
        release = r;
      });
    },
    onFailure: (e) => failures.push(e),
  });
  const fake = asFake(el);
  fake.click();
  eq([el.disabled, fake.getAttribute("aria-busy")], [true, "true"], "busy while the work runs");
  fake.click();
  eq(runs, 1, "a second press while busy starts nothing");
  release();
  await new Promise((r) => setTimeout(r, 0));
  eq([el.disabled, fake.hasAttribute("aria-busy")], [false, false], "ready again");
  const boom = new Error("refused");
  const failing = button({ kind: "action", label: t.label("save"), variant: "primary", onPress: () => Promise.reject(boom), onFailure: (e) => failures.push(e) });
  asFake(failing).click();
  await new Promise((r) => setTimeout(r, 0));
  eq(failures, [boom], "the error went to onFailure");
  eq(failing.disabled, false, "and the button is usable again");
});

/** ADR-014: whileBusy keeps a button that was disabled before disabled after, and passes an error on. */
test("adr014_while_busy_restores_the_state_and_passes_errors_on", async () => {
  fakeControls();
  const el = button({ kind: "plain", label: t.label("save"), variant: "secondary", disabled: true });
  await whileBusy(el, () => undefined);
  eq(el.disabled, true, "still disabled");
  const other = button({ kind: "plain", label: t.label("save"), variant: "secondary" });
  const e = await thrownAsync(() => whileBusy(other, () => Promise.reject(new RangeError("x"))), "the error is passed on");
  assert(e instanceof RangeError, "the same error");
  eq([other.disabled, asFake(other).hasAttribute("aria-busy")], [false, false], "restored after the error");
});

/** ADR-014: a button group keeps reading order, may be empty, and refuses a second primary button. */
test("adr014_button_group_keeps_one_primary", () => {
  fakeControls();
  const a = button({ kind: "submit", id: "a", label: t.label("save"), variant: "primary" });
  const b = button({ kind: "plain", id: "b", label: t.label("cancel"), variant: "ghost" });
  const row = asFake(buttonGroup({ buttons: [a, b], align: "end", id: "actions" }));
  eq(row.children.map((c) => c.getAttribute("id")), ["a", "b"], "reading order");
  eq([row.getAttribute("id"), classes(row)], ["actions", ["ui-button-group", "ui-button-group--end"]], "hooks and alignment");
  eq(asFake(buttonGroup({ buttons: [] })).children.length, 0, "an empty row");
  const c = button({ kind: "plain", label: t.label("cancel"), variant: "primary" });
  assert(thrown(() => buttonGroup({ buttons: [a, c] }), "two primaries") instanceof RangeError, "refused");
});

// ---------------------------------------------------------------------------
// Feedback
// ---------------------------------------------------------------------------

/** R-NF-03: a badge and a banner carry their words, so a state is never colour alone. */
test("r_nf_03_badge_and_banner_carry_their_words", () => {
  freshDom();
  const b = asFake(badge({ tone: "warning", text: "SUBMITTED", data: { "data-state": "SUBMITTED" } }));
  eq([classes(b), b.textContent, b.getAttribute("data-state")], [["ui-badge", "ui-badge--warning"], "SUBMITTED", "SUBMITTED"], "a toned badge with its hook");
  eq(asFake(badge({ tone: "neutral", text: "" })).textContent, "", "an empty badge stays a span, with no invented words");
  const n = asFake(banner({ tone: "error", title: t.label("problem"), body: ["Nothing was saved."], live: "assertive", id: "b1" }));
  eq([n.getAttribute("role"), n.getAttribute("id"), classes(n)], ["alert", "b1", ["ui-callout", "ui-callout--error"]], "an assertive banner is an alert");
  eq(n.children.map((c) => c.getAttribute("class")), ["ui-callout__title"], "the title first");
  eq(n.textContent, "There is a problemNothing was saved.", "the title, then the body");
  eq(asFake(banner({ tone: "info", body: [], live: "polite" })).getAttribute("role"), "status", "a polite banner is a status");
  eq(asFake(banner({ tone: "info", body: [] })).hasAttribute("role"), false, "an off banner has no live role");
});

/** I-72, I-94: a banner and an empty state show approved wording exactly as given. */
test("i72_banner_and_empty_state_keep_approved_wording", () => {
  freshDom();
  const words = t.approved("footer.privacy");
  eq(asFake(banner({ tone: "info", title: words, body: [] })).textContent, words, "the banner title");
  eq(asFake(emptyState({ title: words, text: words })).textContent, `${words}${words}`, "the empty state heading and sentence");
});

/** R-NF-03: the alert region is hidden while empty, shows new words, and an empty show hides it again. */
test("r_nf_03_alert_region_shows_and_clears", () => {
  freshDom();
  const a = alertRegion({ id: "page-alert" });
  const root = asFake(a.root);
  eq([root.getAttribute("role"), root.hasAttribute("hidden"), a.shown()], ["alert", true, false], "an empty alert is hidden");
  a.show(["Refused."]);
  eq([root.hasAttribute("hidden"), root.textContent, a.shown()], [false, "Refused.", true], "shown with its words");
  a.show([]);
  eq([root.hasAttribute("hidden"), root.textContent], [true, ""], "showing nothing hides it");
  a.show(["Again."]);
  a.clear();
  eq([root.hasAttribute("hidden"), root.textContent], [true, ""], "cleared");
});

/** R-NF-03: a status region starts idle and empty, then names its outcome in words. */
test("r_nf_03_status_region_names_its_outcome", () => {
  freshDom();
  const s = statusRegion({ id: "page-status" });
  const f = asFake(s);
  eq([f.getAttribute("role"), f.getAttribute("data-status"), f.textContent], ["status", "idle", ""], "idle and empty");
  setStatus(s, "saved", "Saved.");
  eq([f.getAttribute("data-status"), f.textContent], ["saved", "Saved."], "the outcome");
  setStatus(s, "idle", "");
  eq(f.textContent, "", "emptied");
});

/** R-NF-03: an empty row spans one column when the column count is not a number. */
test("r_nf_03_empty_row_spans_one_column_for_a_count_that_is_not_a_number", () => {
  freshDom();
  for (const n of [Number.NaN, Number.POSITIVE_INFINITY, -3]) {
    eq(asFake(emptyRow(n, { title: "x", text: "y" })).children[0]?.getAttribute("colspan"), "1", `one column for ${String(n)}`);
  }
  eq(asFake(emptyRow(4, { title: "x", text: "y" })).children[0]?.getAttribute("colspan"), "4", "a whole count is kept");
});

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

/** R-NF-03: a page has one main landmark labelled by its h1, with the alert region after the heading parts. */
test("r_nf_03_page_has_one_labelled_main_and_an_alert_region", () => {
  freshDom();
  const state = document.createElement("div");
  const body = document.createElement("div");
  const p = page({ title: t.label("title"), documentTitle: "Your proposals - FSTP", lang: "en", head: [state], body: [body] });
  const main = asFake(p.main);
  eq([main.localName, main.getAttribute("id"), main.getAttribute("aria-labelledby")], ["main", "main", "page-title"], "the labelled landmark");
  eq(main.children.map((c) => c.getAttribute("id") ?? c.localName), ["page-title", "div", "page-alert", "div"], "heading, head part, alert, body");
  eq([document.title, document.documentElement.lang], ["Your proposals - FSTP", "en"], "document title and language");
  p.retitle(t.label("list"), "Proposals - FSTP");
  eq([asFake(p.heading).textContent, document.title], ["Proposals", "Proposals - FSTP"], "retitled");
  p.focusTitle();
  eq(fakeDocument.activeElement, asFake(p.heading), "focus on the heading");
  eq(asFake(page({ title: t.label("title"), documentTitle: "x", lang: "en" }).main).children.length, 2, "a bare page: heading and alert");
});

/** R-NF-03: a card is labelled by its heading when titled; an untitled card has no label to point at. */
test("r_nf_03_card_is_labelled_by_its_heading", () => {
  freshDom();
  const c = asFake(card({ id: "grant-facts", title: "Facts", titleId: "grant-facts-heading", body: ["x"], footer: [] }));
  eq([c.getAttribute("aria-labelledby"), c.getElementsByTagName("h2")[0]?.getAttribute("id")], ["grant-facts-heading", "grant-facts-heading"], "labelled by its heading");
  eq(c.children.map((k) => k.getAttribute("class")), ["ui-card__head", "ui-card__body"], "an empty footer draws no row");
  const bare = asFake(card({ body: [] }));
  eq([bare.hasAttribute("aria-labelledby"), bare.children.length], [false, 1], "no title: body only");
});

/** R-NF-03: a section is labelled by its heading at the level asked, and with no id it stays unlabelled. */
test("r_nf_03_section_is_labelled_at_its_level", () => {
  freshDom();
  const s = asFake(section({ id: "declare-later", title: "Declare", level: 3, body: ["text"] }));
  eq([s.getAttribute("aria-labelledby"), s.children[0]?.localName, s.children[0]?.getAttribute("id")], ["declare-later-heading", "h3", "declare-later-heading"], "default heading id and level");
  const bare = asFake(section({ title: "Plain", body: [] }));
  eq([bare.hasAttribute("aria-labelledby"), bare.children.length], [false, 1], "a heading alone, unlabelled");
  assert(thrown(() => section({ id: "1bad", title: "x", body: [] }), "an id that is not an identifier") instanceof Error, "refused by h");
});

// ---------------------------------------------------------------------------
// Form fields
// ---------------------------------------------------------------------------

/** R-NF-03: a text field binds its label, describes its control by its hint, and puts the hooks on the control. */
test("r_nf_03_text_field_binds_label_hint_and_hooks", () => {
  fakeControls();
  const f = textField({ id: "applicant-name", data: { "data-key": "name" }, label: t.label("name"), hint: t.label("name_hint"), maxLength: 80, value: "Ada" });
  const root = asFake(f.root);
  const control = asFake(f.control);
  eq(root.children.map((c) => c.localName), ["label", "p", "p", "input"], "label, hint, error, control");
  eq(root.children[0]?.getAttribute("for"), "applicant-name", "the label is bound");
  eq([control.getAttribute("data-key"), control.getAttribute("aria-describedby"), control.getAttribute("maxlength"), f.control.value], ["name", "applicant-name-hint", "80", "Ada"], "hooks, hint and value on the control");
  eq([asFake(f.error).getAttribute("id"), f.error.hidden], ["applicant-name-error", true], "a hidden error line");
  const bare = asFake(textArea({ id: "summary", label: t.label("name") }).root);
  eq(bare.children.map((c) => c.localName), ["label", "p", "textarea"], "no hint: label, error, control");
  eq(bare.children[2]?.getAttribute("rows"), "6", "six rows by default");
});

/** R-NF-03: a field error is linked to the control and marks it invalid, and clearing it undoes both. */
test("r_nf_03_field_error_links_and_clears", () => {
  fakeControls();
  const f = textField({ id: "email", label: t.label("name"), hint: t.label("name_hint"), type: "email" });
  f.setError("Enter an email address.");
  const c = asFake(f.control);
  eq([f.error.hidden, f.error.textContent], [false, "Enter an email address."], "shown");
  eq([c.getAttribute("aria-invalid"), c.getAttribute("aria-describedby")], ["true", "email-hint email-error"], "linked after the hint");
  f.setError(null);
  eq([f.error.hidden, c.hasAttribute("aria-invalid"), c.getAttribute("aria-describedby")], [true, false, "email-hint"], "cleared, the hint kept");
  assert(thrown(() => textField({ id: "x", label: t.label("name"), extra: { onclick: "1" } }), "an event handler attribute") instanceof Error, "refused by h");
});

/** R-NF-03: a select field binds its label, keeps the caller's options in order, and takes its error like any field. */
test("r_nf_03_select_field_binds_label_options_and_error", () => {
  fakeControls();
  const options = ["1", "2"].map((v) => h("option", { value: v }, [v]));
  const f = selectField({ id: "pay-milestone-1", name: "milestone", data: { "data-line": "1" }, label: t.label("name"), hint: t.label("name_hint"), options });
  const root = asFake(f.root);
  const control = asFake(f.control);
  eq(root.children.map((c) => c.localName), ["label", "p", "p", "select"], "label, hint, error, control");
  eq([root.children[0]?.getAttribute("for"), control.getAttribute("name"), control.getAttribute("data-line")], ["pay-milestone-1", "milestone", "1"], "bound label, name and hook");
  eq(control.children.map((c) => c.getAttribute("value")), ["1", "2"], "the options in order");
  f.setError("Choose a milestone.");
  eq([control.getAttribute("aria-invalid"), control.getAttribute("aria-describedby")], ["true", "pay-milestone-1-hint pay-milestone-1-error"], "the error is linked");
  const bare = asFake(selectField({ id: "empty", label: t.label("name"), options: [] }).root);
  eq(bare.children.map((c) => c.localName), ["label", "p", "select"], "no hint and no option");
  assert(thrown(() => selectField({ id: "elements", label: t.label("name"), options: [] }), "a clobbering id") instanceof Error, "refused by h");
});

/** R-NF-03: a submit runs its work once with the button busy, and a thrown error goes to the caller. */
test("r_nf_03_on_submit_runs_once_busy_and_reports_a_failure", async () => {
  fakeControls();
  const submit = button({ kind: "submit", id: "go", label: t.label("save"), variant: "primary" });
  const form = formEl("f", [submit]);
  let runs = 0;
  let release: () => void = () => {};
  const failures: unknown[] = [];
  onSubmit(form, submit, () => {
    runs += 1;
    return runs === 1 ? new Promise<void>((r) => (release = r)) : Promise.reject(new Error("boom"));
  }, (e) => failures.push(e));
  const first = new Event("submit", { cancelable: true });
  asFake(form).dispatchEvent(first);
  eq([runs, first.defaultPrevented, submit.disabled, asFake(submit).getAttribute("aria-busy")], [1, true, true, "true"], "busy while the work runs");
  release();
  await Promise.resolve();
  await Promise.resolve();
  eq([submit.disabled, asFake(submit).hasAttribute("aria-busy")], [false, false], "restored after the work");
  asFake(form).dispatchEvent(new Event("submit", { cancelable: true }));
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
  eq([runs, failures.length, String(failures[0])], [2, 1, "Error: boom"], "a thrown error goes to onFailure");
});

/** R-NF-03: a choice is never checked unless asked, and its label follows the control. */
test("r_nf_03_choice_is_unchecked_unless_asked", () => {
  fakeControls();
  const r = choice({ id: "conflict-no", name: "conflicted", value: "no", type: "radio", label: t.label("cancel") });
  eq(asFake(r.root).children.map((c) => c.localName), ["input", "label"], "control, then label");
  eq([r.control.checked, asFake(r.control).getAttribute("value")], [false, "no"], "unchecked, with its value");
  eq(choice({ id: "agree", name: "agree", type: "checkbox", label: t.label("save"), checked: true }).control.checked, true, "checked when asked");
  assert(thrown(() => choice({ id: "elements", name: "x", type: "checkbox", label: t.label("save") }), "a clobbering id") instanceof Error, "refused by h");
});

/** R-NF-03, WCAG 2.2 SC 3.3.1: an error summary links to each field, takes focus, and hides when emptied. */
test("r_nf_03_error_summary_links_fields_and_takes_focus", () => {
  fakeControls();
  const field = textField({ id: "plan-title", label: t.label("name") });
  const plain = document.createElement("div");
  const s = errorSummary("plan-errors", t.label("problem"));
  const root = asFake(s.root);
  eq([root.hasAttribute("hidden"), root.getAttribute("role"), root.getAttribute("aria-labelledby")], [true, "alert", "plan-errors-heading"], "hidden at first");
  s.show([
    { target: field.control, message: "Enter a title." },
    { target: plain, message: "Something else." },
  ]);
  const items = root.getElementsByTagName("li");
  eq(items.map((li) => li.children[0]?.getAttribute("href") ?? null), ["#plan-title", null], "a link to a field with an id, text for one without");
  eq([root.hasAttribute("hidden"), fakeDocument.activeElement], [false, root], "shown and focused");
  items[0]?.children[0]?.click();
  eq(fakeDocument.activeElement, asFake(field.control), "the link focuses its field");
  s.show([]);
  eq([root.hasAttribute("hidden"), root.getElementsByTagName("li").length], [true, 0], "an empty list hides it");
});

/** R-NF-03: form errors put a linked message after each field and a summary first, and clearing removes both. */
test("r_nf_03_form_errors_show_and_clear", () => {
  fakeControls();
  const a = textField({ id: "amount", label: t.label("name") });
  const b = textField({ id: "reason", label: t.label("name") });
  const form = document.createElement("form");
  form.append(a.root, b.root);
  const errors = formErrors(form, "pay-errors", t.label("problem"));
  errors.show([
    { control: a.control, message: "Enter an amount." },
    { control: a.control, message: "Use two decimals." },
  ]);
  const f = asFake(form);
  eq(f.children[0]?.getAttribute("id"), "pay-errors", "the summary first");
  eq(asFake(a.control).getAttribute("aria-describedby"), "amount-message amount-message-2", "two messages, two ids, both linked");
  eq(asFake(a.root).children.map((c) => c.getAttribute("id")), [null, "amount-error", "amount", "amount-message-2", "amount-message"], "each message right after the control");
  errors.show([]);
  eq([f.children.length, asFake(a.control).hasAttribute("aria-invalid"), asFake(a.root).children.length], [2, false, 3], "an empty list clears everything");
});

// ---------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------

/** R-NF-03: a resource list is named, its title is the one link of a row, and actions sit after it. */
test("r_nf_03_resource_list_rows_have_one_link_and_actions_after", () => {
  fakeControls();
  const rows = [
    { id: "7", title: "Solar pumps", state: "DRAFT" },
    { id: "8", title: "Wind maps", state: "SUBMITTED" },
  ];
  const ul = asFake(
    resourceList({
      id: "mine",
      label: t.label("list"),
      items: rows,
      empty: { title: t.label("none"), text: t.label("none_why") },
      item: (r) => ({
        title: r.title,
        href: `/app/proposals/${r.id}`,
        data: { "data-proposal": r.id },
        meta: [`#${r.id}`],
        badge: { tone: "info", text: r.state },
        actions: [button({ kind: "plain", label: t.label("cancel"), variant: "ghost" })],
      }),
    }),
  );
  eq([ul.localName, ul.getAttribute("aria-label"), ul.getAttribute("id")], ["ul", "Proposals", "mine"], "a named list with its hooks");
  const first = ul.children[0];
  eq(first?.getAttribute("data-proposal"), "7", "the row hook");
  eq(first?.getElementsByTagName("a").map((a) => a.getAttribute("href")), ["/app/proposals/7"], "one link per row");
  eq(first?.children.map((c) => classes(c)[0]), ["ui-rows__main", "ui-badge", "ui-resource-item__actions"], "title and facts, badge, then actions");
});

/** R-NF-03: an empty resource list is its empty state, and a row with an unsafe href shows its title as text. */
test("r_nf_03_resource_list_empty_and_unsafe_rows", () => {
  freshDom();
  const empty = asFake(resourceList({ id: "mine", data: { "data-list": "mine" }, label: t.label("list"), items: [], empty: { title: t.label("none"), text: t.label("none_why") }, item: () => ({ title: "x" }) }));
  eq([empty.getAttribute("data-empty-state"), empty.getAttribute("id"), empty.getAttribute("data-list")], ["", "mine", "mine"], "the empty state keeps the list hooks");
  const ul = asFake(resourceList({ label: t.label("list"), items: ["a"], empty: { title: t.label("none"), text: t.label("none_why") }, item: () => ({ title: "Evil", href: "javascript:alert(1)" }) }));
  eq(ul.getElementsByTagName("a").length, 0, "no link");
  eq(ul.children[0]?.textContent, "Evil", "the title as text");
});

// ---------------------------------------------------------------------------
// Row menus, data tables, counts and inline fields
// ---------------------------------------------------------------------------

/** A keydown event with `key`, as the browser sends it. */
function key(k: string): Event {
  return Object.assign(new Event("keydown", { cancelable: true }), { key: k });
}

interface Member {
  readonly account: string;
  readonly name: string | null;
  readonly email: string | null;
  readonly roles: readonly string[];
  readonly actions: number;
}

const MEMBERS: readonly Member[] = [
  { account: "41", name: "Synthetic One", email: "one@e2e.invalid", roles: ["Tenant admin", "Coordinator"], actions: 0 },
  { account: "42", name: null, email: null, roles: [], actions: 1 },
  { account: "43", name: "Synthetic Three", email: "three@e2e.invalid", roles: ["Reviewer"], actions: 3 },
];

function membersTable(rows: readonly Member[], pressed: string[], failures: unknown[]): HTMLElement {
  return dataTable<Member>({
    id: "members-rows",
    caption: t.label("members"),
    primary: { header: t.label("member"), cell: (m) => ({ title: m.name, detail: m.email }) },
    columns: [{ header: t.label("roles"), kind: "badges", cell: (m) => m.roles.map((r) => badge({ tone: "neutral", text: r })) }],
    rows,
    rowHooks: (m) => ({ data: { "data-account": m.account } }),
    actions: {
      header: t.label("actions"),
      menuLabel: t.label("actions"),
      menuName: () => t.label("actions_for"),
      of: (m) =>
        [
          { id: `end-${m.account}`, label: t.label("end"), danger: true, onPress: () => void pressed.push(`end-${m.account}`) },
          { id: `grant-${m.account}`, data: { "data-action": "grant" }, label: t.label("grant"), onPress: () => void pressed.push(`grant-${m.account}`) },
          { id: `verify-${m.account}`, label: t.label("verify"), onPress: () => Promise.reject(new Error("refused")) },
        ].slice(0, m.actions),
      onFailure: (e) => failures.push(e),
    },
    missing: t.label("missing"),
    empty: { title: t.label("none"), text: t.label("none_why") },
  });
}

/** SA-11, R-NF-03: a data table puts the name and a muted email in the row header, badges in a row, and a dash for a missing value. */
test("r_nf_03_data_table_lays_out_name_badges_and_missing_values", () => {
  fakeControls();
  const table = asFake(membersTable(MEMBERS, [], []));
  eq([table.localName, table.getAttribute("id"), classes(table)], ["table", "members-rows", ["ui-table", "ui-data-table"]], "a table with its hook");
  const rows = table.getElementsByTagName("tr").slice(1);
  eq(rows.map((r) => r.getAttribute("data-account")), ["41", "42", "43"], "row hooks on each tr");
  const first = rows[0]?.children ?? [];
  eq([first[0]?.localName, first[0]?.getAttribute("scope")], ["th", "row"], "the primary cell heads its row");
  eq(first[0]?.children.map((c) => [classes(c)[0], c.textContent]), [["ui-table__title", "Synthetic One"], ["ui-table__detail", "one@e2e.invalid"]], "name, then email");
  eq(first[0]?.children[0]?.getAttribute("title"), "Synthetic One", "a long name keeps its whole text as a title");
  eq(first[1]?.children.map((c) => c.textContent), ["Tenant admin", "Coordinator"], "roles as badges");
  eq(first[2]?.children.length, 0, "no action, an empty actions cell");
  const second = rows[1]?.children ?? [];
  eq(second[0]?.textContent, "–Not set–Not set", "a missing name and email show the dash and their words");
  eq(second[1]?.textContent, "–Not set", "no role shows the dash, never an empty cell");
  eq(asFake(missingValue(t.label("missing"))).children[0]?.getAttribute("aria-hidden"), "true", "the dash is hidden from assistive technology");
});

/** R-NF-03: one row action is one small button; it runs once per press and hands a thrown error on. */
test("r_nf_03_data_table_shows_one_action_as_a_small_button", async () => {
  fakeControls();
  const pressed: string[] = [];
  const table = asFake(membersTable(MEMBERS, pressed, []));
  const cell = table.getElementsByTagName("tr")[2]?.children[2];
  const b = cell?.children[0];
  eq([b?.localName, b?.getAttribute("id"), b?.textContent], ["button", "end-42", "End the role"], "the one action as a button");
  eq(classes(b), ["ui-button", "ui-button--danger", "ui-button--small"], "small, and red for a destructive action");
  b?.click();
  await Promise.resolve();
  eq(pressed, ["end-42"], "the press ran the action");
});

/** R-NF-03, WCAG 2.1.1: two or more actions open a menu; destructive actions go last; Escape closes and returns focus. */
test("r_nf_03_data_table_menu_opens_runs_and_closes_by_keyboard", async () => {
  fakeControls();
  const pressed: string[] = [];
  const failures: unknown[] = [];
  const table = asFake(membersTable(MEMBERS, pressed, failures));
  const menu = table.getElementsByTagName("tr")[3]?.children[2]?.children[0];
  const trigger = menu?.children[0];
  const list = menu?.children[1];
  eq(
    [trigger?.getAttribute("aria-haspopup"), trigger?.getAttribute("aria-expanded"), trigger?.getAttribute("aria-label"), trigger?.getAttribute("aria-controls") === list?.getAttribute("id")],
    ["menu", "false", "Actions for Ada", true],
    "a closed menu button that names its row and its menu",
  );
  const items = list?.getElementsByTagName("button") ?? [];
  eq(items.map((i) => [i.getAttribute("id"), i.getAttribute("role")]), [["grant-43", "menuitem"], ["verify-43", "menuitem"], ["end-43", "menuitem"]], "destructive last");
  eq(items[0]?.getAttribute("data-action"), "grant", "item hooks kept");
  trigger?.click();
  eq([trigger?.getAttribute("aria-expanded"), list?.hasAttribute("hidden"), fakeDocument.activeElement === items[0]], ["true", false, true], "open, first item focused");
  items[0]?.dispatchEvent(key("ArrowUp"));
  eq(fakeDocument.activeElement === items[2], true, "ArrowUp wraps to the last item");
  items[2]?.dispatchEvent(key("Escape"));
  eq([trigger?.getAttribute("aria-expanded"), list?.hasAttribute("hidden"), fakeDocument.activeElement === trigger], ["false", true, true], "Escape closes and returns focus");
  trigger?.click();
  items[1]?.click();
  await new Promise((r) => setTimeout(r, 0));
  eq([failures.length, trigger?.getAttribute("aria-expanded"), trigger?.hasAttribute("aria-busy")], [1, "false", false], "a failed action reaches onFailure and the menu settles");
  trigger?.click();
  items[0]?.click();
  await new Promise((r) => setTimeout(r, 0));
  eq(pressed, ["grant-43"], "a chosen action runs");
});

/** R-NF-03: an empty table is the empty state, with the table's hooks. */
test("r_nf_03_data_table_with_no_row_is_the_empty_state", () => {
  fakeControls();
  const e = asFake(membersTable([], [], []));
  eq([e.getAttribute("id"), e.getAttribute("data-empty-state"), e.textContent], ["members-rows", "", "No proposals yetProposals you start appear here."], "the empty state in its place");
});

/** ADR-014: a menu keeps the caller's order, except that destructive actions move to the end. */
test("adr014_menu_order_puts_destructive_actions_last", () => {
  const a = (label: string, danger?: boolean) => ({ label: t.label(label), onPress: () => undefined, ...(danger === undefined ? {} : { danger }) });
  eq(menuOrder([a("end", true), a("grant"), a("verify")]).map((x) => x.label), ["Grant", "Record verification", "End the role"], "danger last");
  eq(menuOrder([]).length, 0, "an empty menu");
  fakeControls();
  const m = asFake(actionMenu({ id: "m", label: t.label("actions"), actions: [], onFailure: () => undefined }));
  m.children[0]?.click();
  eq(fakeDocument.activeElement === m.children[0], false, "an empty menu opens with nothing to focus");
});

/** R-NF-03: a count shows its number and its words, and hides at zero. */
test("r_nf_03_count_badge_shows_words_and_hides_at_zero", () => {
  freshDom();
  const c = asFake(countBadge({ id: "notices-count", count: 1, label: t.label("unread") }));
  eq([c.getAttribute("id"), classes(c), c.hasAttribute("hidden"), c.textContent], ["notices-count", ["ui-count"], false, "11 unread"], "number and words");
  eq(c.children[0]?.getAttribute("aria-hidden"), "true", "the bare number is hidden from assistive technology");
  eq(asFake(countBadge({ count: 0, label: t.label("unread") })).hasAttribute("hidden"), true, "zero hides it");
  eq(asFake(countBadge({ count: Number.NaN, label: t.label("unread") })).children[0]?.textContent, "0", "a count that is not a number counts as zero");
});

/** R-NF-03: an inline field keeps its label above and puts the control and the button on one row. */
test("r_nf_03_inline_field_puts_control_and_button_on_one_row", () => {
  fakeControls();
  const field = textField({ id: "grant-number", label: t.label("number"), hint: "Six digits." });
  const go = button({ kind: "submit", id: "grant-open", label: t.label("open_grant"), variant: "secondary" });
  const root = asFake(inlineField(field, go));
  eq(classes(root), ["ui-field", "ui-inline-field"], "the field root, marked inline");
  eq(root.children.map((c) => c.localName), ["label", "p", "p", "div"], "label, hint, error, then the row");
  const row = root.children[3];
  eq([classes(row), row?.children.map((c) => c.getAttribute("id"))], [["ui-inline-field__row"], ["grant-number", "grant-open"]], "control then button");
  eq(asFake(field.control).getAttribute("aria-describedby"), "grant-number-hint", "the hint still describes the control");
});

// ---------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...sourceFiles(path));
    else if (name.endsWith(".ts")) out.push(path);
  }
  return out;
}

/**
 * Part and variant classes named outside the kit before the kit took
 * them over. Each entry goes once its page moves to a component; the
 * scan fails when an entry is no longer needed, so the list only shrinks.
 */
const KNOWN_LITERALS: Readonly<Record<string, readonly string[]>> = {
  "home/nav.ts": ["ui-skeleton__line"],
  "home/view.ts": ["ui-links--plain", "ui-links__item", "ui-table__num"],
};

/**
 * ADR-014: feature code names no `ui-*__part` or `ui-*--variant` class;
 * only `web/src/ui/` does. The M3 auth and vault entries are left out:
 * they build their own DOM (`auth/dom.ts`) and are not part of `/app/`.
 */
test("adr014_feature_code_names_no_kit_part_or_variant_class", () => {
  const src = join(WEB_DIR, "src");
  const found: Record<string, string[]> = {};
  for (const path of sourceFiles(src)) {
    const rel = path.slice(src.length + 1).split("\\").join("/");
    if (/^(ui|auth|vault|gen)\//.test(rel)) continue;
    const names = [...new Set(readFileSync(path, "utf8").match(/\bui-[a-z0-9-]+?(?:__|--)[a-z0-9-]+/g) ?? [])].sort();
    if (names.length > 0) found[rel] = names;
  }
  eq(found, KNOWN_LITERALS, "kit part and variant classes outside web/src/ui/");
});

/** I-70, ADR-014: every rule of a kit class takes its colours from the token sheet, never a literal colour. */
test("i70_kit_rules_take_colours_from_tokens_only", () => {
  const css = readFileSync(join(WEB_DIR, "src", "site", "ui.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const offenders: string[] = [];
  let kitRules = 0;
  for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const selector = (m[1] ?? "").trim();
    if (!/\.ui-/.test(selector)) continue;
    kitRules += 1;
    if (/#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/.test(m[2] ?? "")) offenders.push(selector);
  }
  assert(kitRules > 50, `the scan read the kit rules: ${String(kitRules)}`);
  eq(offenders, [], "kit rules with a literal colour");
});

/**
 * The classes of `css` that no text of `sources` names: not as a whole
 * word, and not by a template prefix such as `ui-badge--${tone}`.
 * Comments in `css` are left out, and so are classes inside `:not(...)`,
 * which no element needs to carry for the rule to apply.
 */
function unnamedClasses(css: string, sources: readonly string[]): string[] {
  const rules = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/:not\([^()]*\)/g, "");
  const classes = [...new Set([...rules.matchAll(/\.(-?[_a-zA-Z][\w-]*)/g)].map((m) => m[1] ?? ""))];
  const prefixes = new Set(sources.flatMap((s) => [...s.matchAll(/([a-z][\w-]*-)\$\{/g)].map((m) => m[1] ?? "")));
  const words = new Set(sources.flatMap((s) => s.match(/[\w-]+/g) ?? []));
  return classes.filter((c) => !words.has(c) && ![...prefixes].some((p) => c.startsWith(p))).sort();
}

test("adr014_unnamed_classes_finds_a_class_no_source_names", () => {
  const css = ".ui-badge--info, .kept { color: var(--c); } .gone > li { margin: 0; } /* .in-a-comment { } */";
  const sources = ['h("span", { class: `ui-badge--${tone}` })', 'h("p", { class: "kept" })'];
  eq(unnamedClasses(css, sources), ["gone"], "the one class nothing names");
  eq(unnamedClasses(css, []), ["gone", "kept", "ui-badge--info"], "no source names any class");
  eq(unnamedClasses("", sources), [], "an empty sheet");
  // A longer name that contains the class is not a use of it.
  eq(unnamedClasses(".step { margin: 0; }", ['"step-parts"']), ["step"], "a word that only contains the class");
  // A class inside :not() is not styled; the class it qualifies still is.
  eq(unnamedClasses(".body:not(.body--public) > main { margin: 0; }", []), ["body"], "a negated class is no class of the sheet");
});

/** ADR-014: every class `site/ui.css` styles is named somewhere in `web/src`, so the sheet holds no dead rule. */
test("adr014_every_ui_css_class_is_named_in_web_src", () => {
  const src = join(WEB_DIR, "src");
  const css = readFileSync(join(src, "site", "ui.css"), "utf8");
  const sources = allFiles(src)
    .filter((p) => !p.endsWith(".css"))
    .map((p) => readFileSync(p, "utf8"));
  assert(sources.length > 100, `the scan read the sources: ${String(sources.length)}`);
  eq(unnamedClasses(css, sources), [], "classes of site/ui.css that web/src never names");
});

function allFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...allFiles(path));
    else out.push(path);
  }
  return out;
}

/** R-NF-03: a select of known values with Other keeps a value outside the list and reads what the person chose. */
test("r_nf_03_select_or_other_reads_a_listed_value_or_the_other_text", () => {
  fakeControls();
  const options = [{ value: "MIT", label: t.label("name") }, { value: "Apache-2.0", label: t.label("name") }];
  const base = { id: "licence-1", label: t.label("name"), choose: t.label("name"), other: t.label("name"), otherLabel: t.label("name"), options };
  const f = selectOrOther(base);
  const control = asFake(f.control);
  eq(control.children.map((c) => c.getAttribute("value")), ["", "MIT", "Apache-2.0", OTHER_VALUE], "choose, the listed values, then Other");
  eq([f.read(), asFake(f.otherControl).parentElement?.hasAttribute("hidden")], [null, true], "nothing chosen, Other hidden");
  f.control.value = "Apache-2.0";
  eq(f.read(), "Apache-2.0", "a listed value");
  f.control.value = OTHER_VALUE;
  control.dispatchEvent(new Event("change"));
  eq(asFake(f.otherControl).parentElement?.hasAttribute("hidden"), false, "Other shows its field");
  eq(f.read(), null, "an empty Other gives nothing");
  f.otherControl.value = "  CC-BY-NC-4.0 ";
  eq(f.read(), "CC-BY-NC-4.0", "the trimmed Other text");
  const kept = selectOrOther({ ...base, id: "licence-2", value: "EUPL-1.2" });
  eq([kept.control.value, kept.otherControl.value, kept.read()], [OTHER_VALUE, "EUPL-1.2", "EUPL-1.2"], "a stored value outside the list stays as Other");
  const listed = selectOrOther({ ...base, id: "licence-3", value: "MIT" });
  eq([listed.control.value, listed.read()], ["MIT", "MIT"], "a stored listed value is chosen");
});

/** R-NF-03: the value of a select with Other refuses a value the list does not hold unless it came through Other. */
test("r_nf_03_select_or_other_value_refuses_an_unlisted_choice", () => {
  eq(selectOrOtherValue(["MIT"], "MIT", "x"), "MIT", "listed");
  eq(selectOrOtherValue(["MIT"], "GPL-3.0", ""), null, "an unlisted choice");
  eq(selectOrOtherValue(["MIT"], "", ""), null, "no choice");
  eq(selectOrOtherValue(["MIT"], OTHER_VALUE, "   "), null, "a blank Other");
  eq(selectOrOtherValue([], OTHER_VALUE, "EUPL-1.2"), "EUPL-1.2", "Other with an empty list");
});

// ---------------------------------------------------------------------------
// The stepper, shared by the set-up wizard and the programme editor
// ---------------------------------------------------------------------------

const STEPS: readonly StepperItem[] = [
  { key: "a", name: "First", status: "Complete", state: "done", href: "/app/a", current: false },
  { key: "b", name: "Second", status: "Current stage", state: "todo", href: null, current: true, attrs: { "aria-current": "step" } },
  { key: "c", name: "Third", status: "Not started", state: "locked", href: "/app/c", current: false },
];

function stepLis(nav: FakeElement): FakeElement[] {
  return nav.descendants().filter((e) => e.getAttribute("data-step") !== null);
}

/** R-NF-03: each step says its status in words, and only an openable step is a link. */
test("r_nf_03_stepper_lists_steps_with_status_words_and_links", () => {
  freshDom();
  const nav = asFake(stepper(STEPS, { id: "s", label: "Steps" }));
  eq(nav.localName, "nav", "a nav landmark");
  eq(nav.getAttribute("aria-label"), "Steps", "its name");
  eq(nav.getAttribute("class"), "ui-stepper", "the list layout by default");
  eq(stepLis(nav).map((e) => e.textContent), ["✓First: Complete", "2Second: Current stage", "3Third: Not started"], "mark, name and status");
  eq(nav.descendants().filter((e) => e.localName === "a").map((e) => e.getAttribute("href")), ["/app/a", "/app/c"], "a step with a path links");
  eq(stepLis(nav)[1]?.getAttribute("aria-current"), "step", "the caller's attributes reach the li");
  eq(nav.descendants().filter((e) => e.getAttribute("class") === "ui-stepper__compact").length, 0, "no compact bar in a list");
});

/** R-NF-03: the bar layout adds the "n of m" progress line for narrow screens. */
test("r_nf_03_stepper_bar_adds_a_compact_progress_line", () => {
  freshDom();
  const nav = asFake(stepper(STEPS, { id: "s", label: "Steps", layout: "bar", compact: { done: 2, total: 3, text: "Stage 2 of 3: Second" } }));
  eq(nav.getAttribute("class"), "ui-stepper ui-stepper--bar", "the bar class");
  const label = nav.descendants().find((e) => e.getAttribute("id") === "s-compact-label");
  eq(label?.textContent, "Stage 2 of 3: Second", "the compact line in words");
  const progress = nav.descendants().find((e) => e.localName === "progress");
  eq([progress?.getAttribute("value"), progress?.getAttribute("max")], ["2", "3"], "the bar's value");
  const plain = asFake(stepper(STEPS, { id: "t", label: "Steps", layout: "bar" }));
  eq(plain.descendants().filter((e) => e.localName === "progress").length, 0, "no compact line without its text");
});

/** R-NF-03: groups put the steps under headings in the caller's order, and a number overrides the place. */
test("r_nf_03_stepper_groups_steps_under_headings", () => {
  freshDom();
  const numbered = STEPS.map((s, i) => ({ ...s, number: i + 7 }));
  const nav = asFake(stepper(numbered, { id: "s", label: "Steps", groups: [{ title: "One", keys: ["a", "b"], attrs: { "data-group": "1" } }, { title: "Two", keys: ["c"] }, { title: "Empty", keys: [] }] }));
  const groups = nav.descendants().filter((e) => e.getAttribute("class") === "ui-stepper__group");
  eq(groups.map((g) => g.getElementsByTagName("h2")[0]?.textContent), ["One", "Two", "Empty"], "one heading per group");
  eq(groups.map((g) => g.descendants().filter((e) => e.getAttribute("data-step") !== null).map((e) => e.getAttribute("data-step"))), [["a", "b"], ["c"], []], "each step under its group");
  eq(groups[0]?.getAttribute("data-group"), "1", "the group's attributes");
  eq(stepLis(nav)[1]?.textContent, "8Second: Current stage", "the given number shows in the mark");
});

/** R-NF-03: fact rows put the label and its badge first, then the fact, the detail and the actions, with the hooks on each row. */
test("r_nf_03_fact_rows_lay_out_label_badge_fact_detail_and_actions", () => {
  fakeControls();
  const ul = asFake(
    factRows({
      id: "parts",
      label: t.label("list"),
      rows: [
        { label: "Backups", data: { "data-row": "backups" }, badge: { tone: "success", text: "Fine" }, value: ["Ran an hour ago."], detail: ["Nothing to do."], actions: [button({ kind: "plain", label: t.label("save"), variant: "secondary" })] },
        { label: "Mail", badge: { tone: "error", text: "Problem" }, value: ["Mail does not work."] },
      ],
    }),
  );
  eq([ul.localName, ul.getAttribute("aria-label"), ul.getAttribute("id")], ["ul", "Proposals", "parts"], "a named list with its hooks");
  const first = ul.children[0];
  eq(first?.getAttribute("data-row"), "backups", "the row hook");
  eq(first?.children.map((c) => classes(c)[0]), ["ui-fact__label", "ui-fact__badge", "ui-fact__value", "ui-fact__detail", "ui-fact__actions"], "label, badge, fact, detail, actions");
  eq(first?.children[1]?.textContent, "Fine", "the state in words");
  eq(ul.children[1]?.children.map((c) => classes(c)[0]), ["ui-fact__label", "ui-fact__badge", "ui-fact__value"], "a row leaves out what it lacks");
});

/** R-NF-03: a fact row with only a label is a label, and an empty detail or action list adds no element. */
test("r_nf_03_fact_rows_leave_out_empty_parts", () => {
  fakeControls();
  const ul = asFake(factRows({ label: t.label("list"), rows: [{ label: "Ada", value: [], detail: [], actions: [] }] }));
  eq(ul.children[0]?.children.map((c) => classes(c)[0]), ["ui-fact__label"], "only the label");
  eq(asFake(factRows({ label: t.label("list"), rows: [] })).children.length, 0, "no rows, an empty list");
});

/** R-NF-03: a server value in a fact row stays text, never markup. */
test("r_nf_03_fact_rows_show_server_values_as_text", () => {
  fakeControls();
  const ul = asFake(factRows({ label: t.label("list"), rows: [{ label: "<b>x</b>", value: ["<i>y</i>"] }] }));
  eq(ul.children[0]?.children[0]?.textContent, "<b>x</b>", "the label as text");
  eq(ul.getElementsByTagName("b").length, 0, "no element made from the label");
  eq(ul.getElementsByTagName("i").length, 0, "no element made from the value");
});

/** R-NF-03: key facts are a two-column list with the row hooks on each value, and a server value stays text. */
test("r_nf_03_key_facts_pair_labels_and_values", () => {
  fakeControls();
  const dl = asFake(keyFacts({ id: "facts", rows: [{ label: "Budget", value: ["€5"], id: "budget" }, { label: "<i>Zone</i>", value: ["<b>x</b>"] }] }));
  eq([dl.localName, dl.getAttribute("id"), dl.getAttribute("class")], ["dl", "facts", "facts"], "a facts list with its hooks");
  eq(dl.children.map((c) => c.localName), ["dt", "dd", "dt", "dd"], "label then value, per row");
  eq(dl.children[1]?.getAttribute("id"), "budget", "the row hook on its value");
  eq([dl.getElementsByTagName("i").length, dl.getElementsByTagName("b").length], [0, 0], "no markup from text");
  eq(asFake(keyFacts({ rows: [] })).children.length, 0, "no rows, an empty list");
});
