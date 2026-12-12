// The payment pages (lane L-UI2; M5 design sections 1.2, 5 and 6;
// `docs/design/10-post-grant-screens.md` "Payment requests"): the status
// list, the request form, the request page with line review, approval,
// release and confirmation, and the resubmission.
//
// - I-58: each line names a milestone and an amount. The cell checks the
//   amount against what is available and refuses a line above it.
// - I-32: the checks are the cell's. The page shows their result.
// - I-05, I-31, I-33, SoD-04: the cell decides release. The page shows
//   the rule when it refuses.
// - ADR-006: amounts are strings. The browser adds nothing up.
// - I-86: the page shows no bank detail. The payee details open on the
//   vault page.

import { moneyWords, dayWords } from "../ui/format.js";
import { h, type Child } from "../core/dom.js";
import type { I18n, Label } from "../core/i18n.js";
import { frame, guarded, idRoute, readOp, type JudgingPage } from "../reviewer/kit.js";
import { emptyState } from "../ui/feedback.js";
import { GRANT_PATHS, act, anyObject, badge, can, isVaultUrl, labels, link, rolesOrNull, type Frame, type PageEnv } from "../grant/kit.js";
import {
  closeBody,
  decodeOverview,
  decodePayments,
  decodeLineReview,
  decodeRedirect,
  isAmountText,
  lineBody,
  paymentBody,
  reviewBody,
  type LineBody,
  type LineEvidence,
  type LineReviewView,
  type MilestoneInfo,
  type Overview,
  type RequestRow,
} from "../grant/models.js";
import { TEMPLATE_LICENCES } from "../onboarding/licences.js";
import { formEl, inlineField, onSubmit, selectField, selectOrOther, textField } from "../ui/form.js";
import { button } from "../ui/button.js";
import { card } from "../ui/layout.js";
import { keyFacts } from "../ui/list.js";

/** The state badge of a request: the plain label with the formal state beside it (I-96). */
export function statusBadge(t: I18n, s: string): HTMLElement {
  return badge(t.label(`pay.status.${s}`), s);
}

/** The distinct milestone numbers of a request, in line order. */
function milestonesOf(r: RequestRow): string[] {
  return [...new Set(r.lines.map((l) => l.milestone))];
}

/**
 * The human label of a payment request: its ordinal among the requests of
 * the grant, when known (R-NF-04). Milestone numbers are database ids, so
 * the label never shows them. The 64-bit reference stays in the address
 * and in the `data-reference` of `requestReference`.
 */
export function requestLabel(t: I18n, r: RequestRow, ordinal: number | null): Label {
  if (ordinal !== null && ordinal > 0) {
    return t.label("pay.request.n", { n: String(ordinal) });
  }
  return t.label(r.kind === "hardship" ? "pay.request.hardship" : "pay.request.plain");
}

/** An empty marker that carries the request reference for support and tests, never shown as text. */
/** An amount in euros, or the cell's text when it is not one. */
function euros(a: string): string {
  return moneyWords(a) ?? a;
}

/**
 * The key facts of a request as rows: its status as a word badge, its
 * kind and its automated checks. The status row keeps `#pay-status`.
 */
function requestFacts(t: I18n, r: RequestRow): HTMLElement {
  return keyFacts({
    rows: [
      { id: "pay-status", data: { "data-status": r.status }, label: t.label("pay.detail.status"), value: [statusBadge(t, r.status)] },
      { label: t.label("pay.list.col_kind"), value: [t.label(`pay.kind.${r.kind}`)] },
      { label: t.label("pay.detail.checks"), value: [checks(t, r)] },
    ],
  });
}

function requestReference(_t: I18n, r: RequestRow): HTMLElement {
  return h("span", { id: "pay-reference", "data-reference": r.request, hidden: true });
}

/** The position (from 1) of `request` among `rows`, ordered by reference. */
function ordinalOf(rows: readonly RequestRow[], request: string): number {
  const ids = rows.map((x) => x.request).sort((a, b) => (a.length === b.length ? (a < b ? -1 : 1) : a.length - b.length));
  return ids.indexOf(request) + 1;
}

function total(t: I18n, r: RequestRow): HTMLElement[] {
  const money = (a: string): string => moneyWords(a) ?? a;
  return r.lines.map((l, i) =>
    h("div", { "data-milestone": l.milestone }, [
      t.label("pay.detail.line", { n: String(i + 1), amount: money(l.requested) }),
      l.approved === null ? "" : ` (${t.label("pay.detail.line_approved")} ${money(l.approved)})`,
    ]),
  );
}

/**
 * The two runs of the automated checks (I-32). A run the cell still has to record shows as
 * running: the submission run while the request is SUBMITTED, the acceptance run while it is
 * SUBMITTED or UNDER_REVIEW. Only a run that cannot come any more shows as not passed.
 */
function checks(t: I18n, r: RequestRow): HTMLElement {
  const one = (id: string, ok: boolean, running: boolean): HTMLElement =>
    h("div", { "data-check": id }, [t.label(id), ": ", t.label(ok ? "pay.checks.pass" : running ? "pay.checks.running" : "pay.checks.fail")]);
  return h("div", {}, [
    one("pay.checks.sub", r.submission_checks, r.status === "SUBMITTED"),
    one("pay.checks.acc", r.acceptance_checks, r.status === "SUBMITTED" || r.status === "UNDER_REVIEW"),
  ]);
}

/**
 * I-32: whether the decision on line `line` waits for the acceptance checks. The decision on the
 * last open line can make the request ACCEPTED, which the cell refuses until the acceptance run
 * passed. So the page holds that one decision back and says why, instead of a bare refusal.
 */
export function waitsForChecks(r: RequestRow, line: string): boolean {
  const open = r.lines.filter((l) => l.approved === null);
  return !r.acceptance_checks && open.length === 1 && open[0]?.line === line;
}

/**
 * Whether the lead may request a payment on a grant in `state`. The cell
 * takes a request on a grant in IN_EXECUTION only, so the pages offer the
 * form then and never before the contract is in force.
 */
export function requestsOpen(state: string): boolean {
  return state === "IN_EXECUTION";
}

/** The grant state the overview reply names, or null when the read failed. */
function overviewOf(r: { readonly ok: true; readonly data: Overview } | { readonly ok: false }): Overview | null {
  return r.ok ? decodeOverview(r.data) : null;
}

// ---------------------------------------------------------------------------
// The status list
// ---------------------------------------------------------------------------

async function mountList(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const f = frame(env, t, t.label("pay.list.title"));
  await guarded(f, async () => {
    const r = await readOp(env, "payment.status", { proposal }, (v): v is readonly RequestRow[] => decodePayments(v) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(GRANT_PATHS.grant(proposal), t.label("pay.list.back"))])]);
      return;
    }
    const rows = decodePayments(r.data) ?? [];
    const roles = await rolesOrNull();
    const body: Child[] = [
      h("p", {}, [link(GRANT_PATHS.grant(proposal), t.label("pay.list.back"))]),
      h("p", { class: "text-sm" }, [t.label("pay.callout.mode")]),
    ];
    if (can(roles, "applicant", proposal)) {
      // The overview is a cell read, not a vault one (H-07): it names the
      // grant state, so the lead is offered a request only when the cell takes one.
      const o = overviewOf(await readOp(env, "grant.overview", { proposal }, (v): v is Overview => decodeOverview(v) !== null));
      if (o !== null && requestsOpen(o.state)) {
        body.push(h("p", {}, [link(GRANT_PATHS.paymentNew(proposal), t.label("pay.list.new"))]));
      } else if (o !== null) {
        body.push(h("p", { "data-requests": "not-yet" }, [t.label("pay.list.not_yet")]));
      }
    }
    for (const x of rows) {
      if (x.status === "CHECKS_FAILED") {
        body.push(h("p", { class: "fstp-alert", "data-callout": "checks-failed" }, [t.label("pay.callout.checks_failed")]));
        break;
      }
    }
    for (const x of rows) {
      if (x.status === "CHANGES_REQUESTED") {
        body.push(h("p", { class: "fstp-alert", "data-callout": "changes-requested" }, [t.label("pay.callout.changes_requested")]));
        break;
      }
    }
    if (rows.length === 0) {
      body.push(emptyState({ icon: "hand-coins", title: t.label("pay.list.none_title"), text: t.label("pay.list.none"), attrs: { id: "pay-none" } }));
    } else {
      body.push(
        h("table", { id: "pay-table" }, [
          h("caption", {}, [t.label("pay.list.caption")]),
          h("thead", {}, [
            h("tr", {}, [
              h("th", { scope: "col" }, [t.label("pay.list.col_request")]),
              h("th", { scope: "col" }, [t.label("pay.list.col_status")]),
              h("th", { scope: "col" }, [t.label("pay.list.col_kind")]),
              h("th", { scope: "col" }, [t.label("pay.list.col_requested")]),
              h("th", { scope: "col" }, [t.label("pay.list.col_checks")]),
            ]),
          ]),
          h(
            "tbody",
            {},
            rows.map((x) =>
              h("tr", { "data-request": x.request, "data-status": x.status }, [
                h("th", { scope: "row" }, [h("a", { href: GRANT_PATHS.payment(proposal, x.request) }, [requestLabel(t, x, ordinalOf(rows, x.request))])]),
                h("td", {}, [statusBadge(t, x.status)]),
                h("td", {}, [t.label(`pay.kind.${x.kind}`)]),
                h("td", {}, total(t, x)),
                h("td", {}, [checks(t, x)]),
              ]),
            ),
          ),
        ]),
      );
    }
    f.show(body);
  });
}

// ---------------------------------------------------------------------------
// The form
// ---------------------------------------------------------------------------

interface LineInputs {
  readonly root: HTMLElement;
  readonly milestone: HTMLSelectElement;
  readonly amount: HTMLInputElement;
  readonly location: HTMLInputElement;
  readonly release: HTMLInputElement;
  readonly licence: () => string | null;
  readonly report: HTMLInputElement;
}

function available(m: MilestoneInfo): string | null {
  // The available amount is the cell's to say (ADR-006, I-58): the page copies the cell's
  // `available` and computes nothing. A closed milestone offers nothing. An older cell that
  // names no `available` gets "Fill available" only for a wholly unpaid milestone.
  if (m.closed) {
    return null;
  }
  if (m.available !== null) {
    return m.available === "0.00" ? null : m.available;
  }
  return m.paid === null || m.paid === "0.00" ? m.amount : null;
}

function optionLabel(t: I18n, m: MilestoneInfo): ReturnType<I18n["label"]> {
  const args = { id: m.milestone, amount: moneyWords(m.amount) ?? m.amount, due: m.due === null ? "-" : (dayWords(m.due) ?? m.due) };
  if (m.closed) {
    return t.label("pay.form.milestone_option_closed", args);
  }
  return m.available === null ? t.label("pay.form.milestone_option", args) : t.label("pay.form.milestone_option_available", { ...args, available: moneyWords(m.available) ?? m.available });
}

function lineInputs(t: I18n, n: number, milestones: readonly MilestoneInfo[]): LineInputs {
  const k = String(n);
  // The milestones are the cell's: the form is offered only when it names some.
  const m = selectField({
    id: `pay-milestone-${k}`,
    name: "milestone",
    label: t.label("pay.form.milestone_pick", { n: k }),
    options: milestones.map((x) => h("option", { value: x.milestone }, [optionLabel(t, x)])),
  });
  const milestone = m.control;
  const mroot = m.root;
  const amount = textField({ id: `pay-amount-${k}`, label: t.label("pay.form.amount", { n: k }), autocomplete: "off", extra: { inputmode: "decimal" } });
  const location = textField({ id: `pay-location-${k}`, label: t.label("pay.form.location", { n: k }), autocomplete: "off", extra: { inputmode: "url" } });
  const release = textField({ id: `pay-release-${k}`, label: t.label("pay.form.release", { n: k }), autocomplete: "off" });
  const licence = selectOrOther({
    id: `pay-licence-${k}`,
    label: t.label("pay.form.licence", { n: k }),
    choose: t.label("pay.form.licence_choose"),
    options: TEMPLATE_LICENCES.map((l) => ({ value: l, label: t.label(`pay.licence.${l}`) })),
    other: t.label("pay.form.licence_other"),
    otherLabel: t.label("pay.form.licence_other_value", { n: k }),
  });
  const report = textField({ id: `pay-report-${k}`, label: t.label("pay.form.report", { n: k }), autocomplete: "off" });
  const fill = button({ kind: "plain", id: `pay-fill-${k}`, label: t.label("pay.form.fill", { n: k }), variant: "secondary" });
  fill.addEventListener("click", () => {
    const m = milestones.find((x) => x.milestone === milestone.value);
    const a = m === undefined ? null : available(m);
    if (a !== null) {
      amount.control.value = a;
    }
  });
  return {
    root: h("fieldset", { class: "card" }, [mroot, amount.root, fill, location.root, release.root, licence.root, report.root]),
    milestone,
    amount: amount.control,
    location: location.control,
    release: release.control,
    licence: licence.read,
    report: report.control,
  };
}

async function mountForm(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const resubmit = params["request"];
  const f = frame(env, t, resubmit === undefined ? t.label("pay.form.title") : t.label("pay.resubmit.title"));
  await guarded(f, async () => {
    const r = await readOp(env, "grant.overview", { proposal }, (v): v is Overview => decodeOverview(v) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.list.back"))])]);
      return;
    }
    const o = decodeOverview(r.data);
    const milestones = o?.milestones ?? [];
    // A request is offered only while the cell takes one, on a milestone it names.
    if (o === null || !requestsOpen(o.state) || milestones.length === 0) {
      f.show([
        h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.list.back"))]),
        h("p", { "data-requests": "not-yet" }, [t.label(o !== null && requestsOpen(o.state) ? "pay.form.no_milestones" : "pay.list.not_yet")]),
      ]);
      return;
    }
    const rows: LineInputs[] = [];
    const slot = h("div", { id: "pay-lines" });
    const addRow = (): void => {
      const r = lineInputs(t, rows.length + 1, milestones);
      rows.push(r);
      slot.append(r.root);
    };
    addRow();
    const more = button({ kind: "plain", id: "pay-add", label: t.label("pay.form.add"), variant: "secondary" });
    more.addEventListener("click", () => {
      if (rows.length < 8) {
        addRow();
      }
    });
    const submit = button({ kind: "submit", id: "pay-submit", label: t.label("pay.form.submit"), variant: "primary" });
    const form = formEl("pay-form", [slot, more, h("p", { class: "text-sm" }, [t.label("pay.form.total_note")]), submit]);
    onSubmit(form, submit, async () => {
      f.clearAlert();
      const lines: LineBody[] = [];
      for (const [i, r] of rows.entries()) {
        const b = lineBody(r.milestone.value.trim(), r.amount.value.trim(), {
          location: r.location.value,
          release: r.release.value,
          licence: r.licence() ?? "",
          report: r.report.value,
        });
        if (!b.ok) {
          f.alert(t.label("pay.form.err", { n: String(i + 1) }));
          return;
        }
        lines.push(b.value);
      }
      const done =
        resubmit === undefined
          ? await act(env, "payment.submit", { proposal }, paymentBody(lines), anyObject)
          : await act(env, "payment.resubmit", { request: resubmit }, paymentBody(lines), anyObject);
      if (!done.ok) {
        f.problem(done.problem);
        return;
      }
      f.status(t.label("pay.form.done"));
      env.navigate(GRANT_PATHS.payments(proposal));
    }, f.failed);
    f.show([h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.list.back"))]), h("p", {}, [t.label("pay.form.intro")]), form]);
  });
}

// ---------------------------------------------------------------------------
// One request
// ---------------------------------------------------------------------------

function simple(
  env: PageEnv,
  t: I18n,
  f: Frame,
  key: "approve" | "release" | "paid" | "withdraw",
  op: string,
  r: RequestRow,
  reload: () => Promise<void>,
): HTMLElement {
  const b = button({ kind: "action", id: `pay-${key}-submit`, label: t.label(`pay.${key}.submit`), variant: "secondary", onPress: async () => {
    f.clearAlert();
    const a = await act(env, op, { request: r.request }, {}, anyObject);
    if (!a.ok) {
      f.problem(a.problem);
      return;
    }
    await reload();
    f.status(t.label(`pay.${key}.done`));
  }, onFailure: f.failed });
  b.className = "fstp-primary";
  return card({ id: `pay-${key}`, titleId: `pay-${key}-heading`, title: t.label(`pay.${key}.heading`), body: [h("p", {}, [t.label(`pay.${key}.intro`)]), b] });
}

function reviewSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow, reload: () => Promise<void>): HTMLElement {
  const forms = r.lines.map((l, i) => {
    const n = { line: String(i + 1) };
    const approved = textField({ id: `pay-review-amount-${l.line}`, label: t.label("pay.review.approved", n), autocomplete: "off", extra: { inputmode: "decimal", value: l.requested } });
    const reason = textField({ id: `pay-review-reason-${l.line}`, label: t.label("pay.review.reason", n), autocomplete: "off" });
    const submit = button({ kind: "submit", id: `pay-review-submit-${l.line}`, label: t.label("pay.review.submit", n), variant: "primary" });
    const held = waitsForChecks(r, l.line);
    if (held) {
      submit.disabled = true;
    }
    const form = formEl(`pay-review-form-${l.line}`, [approved.root, reason.root, submit]);
    onSubmit(form, submit, async () => {
      f.clearAlert();
      if (held) {
        f.alert(t.label("pay.review.wait"));
        return;
      }
      const v = approved.control.value.trim();
      if (!isAmountText(v)) {
        f.alert(t.label("pay.review.err"));
        return;
      }
      const a = await act(env, "payment.review_line", { request: r.request, line: l.line }, reviewBody(v, reason.control.value), anyObject);
      if (!a.ok) {
        f.problem(a.problem);
        return;
      }
      await reload();
      f.status(t.label("pay.review.done"));
    }, f.failed);
    return form;
  });
  const why = textField({ id: "pay-changes-reason", label: t.label("pay.changes.reason"), autocomplete: "off" });
  const ask = button({ kind: "submit", id: "pay-changes-submit", label: t.label("pay.changes.submit"), variant: "secondary" });
  const changes = formEl("pay-changes-form", [inlineField(why, ask)]);
  onSubmit(changes, ask, async () => {
    f.clearAlert();
    const b = closeBody(why.control.value);
    if (b === null) {
      f.alert(t.label("pay.changes.err"));
      return;
    }
    const a = await act(env, "payment.request_changes", { request: r.request }, b, anyObject);
    if (!a.ok) {
      f.problem(a.problem);
      return;
    }
    await reload();
    f.status(t.label("pay.changes.done"));
  }, f.failed);
  // I-32: while the acceptance run is not recorded, say so in plain words, and offer to look again.
  const running: Child[] = r.acceptance_checks
    ? []
    : [
        h("p", { id: "pay-review-checks-running", class: "fstp-alert", "data-callout": "checks-running" }, [t.label("pay.review.checks_running")]),
        button({ kind: "action", id: "pay-review-recheck", label: t.label("pay.review.recheck"), variant: "secondary", onPress: reload, onFailure: f.failed }),
      ];
  return card({ id: "pay-review", titleId: "pay-review-heading", title: t.label("pay.review.heading"), body: [h("p", {}, [t.label("pay.review.intro")]), ...running, ...forms, changes] });
}

function payeeSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow): HTMLElement {
  const b = button({ kind: "action", id: "pay-payee-submit", label: t.label("pay.payee.submit"), variant: "secondary", onPress: async () => {
    f.clearAlert();
    const a = await act(env, "vault.bank.view_for_release", { request: r.request }, {}, decodeRedirect);
    if (!a.ok) {
      f.problem(a.problem);
      return;
    }
    if (!isVaultUrl(a.data, location)) {
      f.alert(t.label("pay.payee.bad"));
      return;
    }
    location.assign(a.data);
  }, onFailure: f.failed });
  return card({ id: "pay-payee", titleId: "pay-payee-heading", title: t.label("pay.payee.heading"), body: [h("p", {}, [t.label("pay.payee.intro")]), b] });
}

function closeSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow, reload: () => Promise<void>): HTMLElement {
  const reason = textField({ id: "pay-close-reason", label: t.label("pay.close.reason"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "pay-close-submit", label: t.label("pay.close.submit"), variant: "primary" });
  const form = formEl("pay-close-form", [inlineField(reason, submit)]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const b = closeBody(reason.control.value);
    if (b === null) {
      f.alert(t.label("pay.close.err"));
      return;
    }
    const a = await act(env, "payment.close", { request: r.request }, b, anyObject);
    if (!a.ok) {
      f.problem(a.problem);
      return;
    }
    await reload();
    f.status(t.label("pay.close.done"));
  }, f.failed);
  return card({ id: "pay-close", titleId: "pay-close-heading", title: t.label("pay.close.heading"), body: [form] });
}

async function mountRequest(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const id = params["request"] ?? "";
  const f = frame(env, t, t.label("pay.detail.title"));
  // R-PR-08: whether this page showed the assigned reviewer's line review view.
  const seen = { review: false, lastOpen: 0, acceptance: false };
  const render = async (): Promise<void> => {
    const res = await readOp(env, "payment.status", { proposal }, (v): v is readonly RequestRow[] => decodePayments(v) !== null);
    if (!res.ok) {
      if (await reviewerFallback(env, t, f, proposal, id, seen, render)) {
        return;
      }
      f.problem(res.problem);
      f.show([h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.detail.back"))])]);
      return;
    }
    const r = (decodePayments(res.data) ?? []).find((x) => x.request === id);
    if (r === undefined) {
      f.alert(t.label("pay.detail.not_found"));
      f.show([h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.detail.back"))])]);
      return;
    }
    const roles = await rolesOrNull();
    f.retitle(requestLabel(t, r, ordinalOf(decodePayments(res.data) ?? [], id)));
    const body: Child[] = [
      requestReference(t, r),
      requestFacts(t, r),
      h("table", { id: "pay-lines-table", class: "ui-table status-table" }, [
        h("caption", {}, [t.label("pay.detail.lines")]),
        h("thead", {}, [
          h("tr", {}, [
            h("th", { scope: "col" }, [t.label("pay.detail.line_col")]),
            h("th", { scope: "col" }, [t.label("pay.detail.line_requested")]),
            h("th", { scope: "col" }, [t.label("pay.detail.line_approved")]),
          ]),
        ]),
        h(
          "tbody",
          {},
          r.lines.map((l, i) =>
            h("tr", { "data-line": l.line, "data-milestone": l.milestone }, [
              h("th", { scope: "row" }, [t.label("pay.detail.line_name", { n: String(i + 1) })]),
              h("td", {}, [euros(l.requested)]),
              h("td", {}, [l.approved === null ? t.label("pay.detail.line_none") : euros(l.approved)]),
            ]),
          ),
        ),
      ]),
      h("p", { class: "text-sm" }, [t.label("pay.sod")]),
    ];
    if (r.status === "CHECKS_FAILED") {
      body.push(
        card({ id: "pay-checks-failed", titleId: "pay-checks-failed-heading", title: t.label("pay.detail.checks_failed_title"), body: [
          h("p", {}, [t.label("pay.callout.checks_failed")]),
          h("p", { class: "text-sm" }, [t.label("pay.detail.checks_failed_intro")]),
          h("p", { id: "pay-checks-failed-who" }, [t.label("pay.detail.checks_failed_who")]),
        ] }),
      );
    }
    const lead = can(roles, "applicant", proposal);
    if (lead && (r.status === "CHECKS_FAILED" || r.status === "CHANGES_REQUESTED")) {
      body.push(h("p", {}, [h("a", { id: "pay-resubmit", href: GRANT_PATHS.resubmit(proposal, r.request) }, [t.label("pay.detail.edit")])]));
    }
    if (lead && ["SUBMITTED", "CHECKS_FAILED", "UNDER_REVIEW", "CHANGES_REQUESTED", "DRAFT"].includes(r.status)) {
      body.push(simple(env, t, f, "withdraw", "payment.withdraw", r, render));
    }
    if (r.status === "UNDER_REVIEW" && can(roles, "committee_member")) {
      body.push(reviewSection(env, t, f, r, render));
    }
    if (r.status === "ACCEPTED" && can(roles, "finance_approver")) {
      body.push(simple(env, t, f, "approve", "payment.approve", r, render));
    }
    if (r.status === "PAYMENT_APPROVED" && can(roles, "payment_releaser")) {
      body.push(simple(env, t, f, "release", "payment.release", r, render));
    }
    if (r.status === "RELEASED" && can(roles, "payment_releaser")) {
      body.push(payeeSection(env, t, f, r));
    }
    if (r.status === "RELEASED" && can(roles, "finance_approver")) {
      body.push(simple(env, t, f, "paid", "payment.confirm_paid", r, render));
    }
    if (["PAID", "REJECTED", "WITHDRAWN"].includes(r.status) && can(roles, "programme_manager")) {
      body.push(closeSection(env, t, f, r, render));
    }
    // A quiet link back to the list, after the work of the page.
    body.push(h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.detail.back"))]));
    f.show(body);
  };
  await guarded(f, render);
}

/**
 * The assigned reviewer's request page (R-PR-08, lane m5/polish-access). A committee member
 * reads no `payment.status`, so the page reads `payment.line_review_view`, which the cell
 * serves to the declared, conflict-free assigned reviewer while the request is UNDER_REVIEW.
 * It shows the request with the same labels and chips as the full page, each line with its
 * evidence, and the line review forms. Once the last line is decided the view closes, and the
 * page says the review is complete. `true` when it rendered the page.
 */
async function reviewerFallback(
  env: PageEnv,
  t: I18n,
  f: Frame,
  proposal: string,
  id: string,
  seen: { review: boolean; lastOpen: number; acceptance: boolean },
  reload: () => Promise<void>,
): Promise<boolean> {
  const roles = await rolesOrNull();
  if (!can(roles, "committee_member")) {
    return false;
  }
  // R-PR-08, SoD-12 (2026-11-13): the assigned reviewer also reads the grant overview.
  // Quiet links at the end of the page: the grant overview, then back to Operations.
  const back = h("p", {}, [
    h("a", { id: "pay-reviewer-grant", href: GRANT_PATHS.grant(proposal) }, [t.label("pay.reviewer.grant")]),
    " · ",
    link(GRANT_PATHS.operations, t.label("pay.reviewer.back")),
  ]);
  const v = await readOp(env, "payment.line_review_view", { proposal, request: id }, (x): x is LineReviewView => decodeLineReview(x) !== null);
  const view = v.ok ? decodeLineReview(v.data) : null;
  if (view === null) {
    if (!seen.review) {
      return false;
    }
    // I-32: the view closes when the review completes, and also when the acceptance checks
    // failed or the request went back to the grantee. Only the first follows a ready last line.
    const done = seen.lastOpen <= 1 && seen.acceptance;
    f.show([
      done ? h("p", { id: "pay-review-complete" }, [t.label("pay.reviewer.complete")]) : h("p", { id: "pay-review-left" }, [t.label("pay.reviewer.left")]),
      back,
    ]);
    return true;
  }
  seen.review = true;
  const r = view.request;
  seen.lastOpen = r.lines.filter((l) => l.approved === null).length;
  seen.acceptance = r.acceptance_checks;
  f.retitle(requestLabel(t, r, null));
  const ev = (line: string): LineEvidence | undefined => view.evidence.find((e) => e.line === line);
  const cell = (s: string | null | undefined): string => (s === null || s === undefined || s === "" ? "-" : s);
  f.show([
    h("p", {}, [t.label("pay.reviewer.intro")]),
    requestReference(t, r),
    requestFacts(t, r),
    h("table", { id: "pay-lines-table", class: "ui-table status-table" }, [
      h("caption", {}, [t.label("pay.detail.lines")]),
      h("thead", {}, [
        h("tr", {}, [
          h("th", { scope: "col" }, [t.label("pay.detail.line_col")]),
          h("th", { scope: "col" }, [t.label("pay.detail.line_requested")]),
          h("th", { scope: "col" }, [t.label("pay.detail.line_approved")]),
          h("th", { scope: "col" }, [t.label("pay.reviewer.location")]),
          h("th", { scope: "col" }, [t.label("pay.reviewer.release")]),
          h("th", { scope: "col" }, [t.label("pay.reviewer.licence")]),
          h("th", { scope: "col" }, [t.label("pay.reviewer.report")]),
        ]),
      ]),
      h(
        "tbody",
        {},
        r.lines.map((l, i) => {
          const e = ev(l.line);
          return h("tr", { "data-line": l.line, "data-milestone": l.milestone }, [
            h("th", { scope: "row" }, [t.label("pay.detail.line_name", { n: String(i + 1) })]),
            h("td", {}, [euros(l.requested)]),
            h("td", {}, [l.approved === null ? t.label("pay.detail.line_none") : euros(l.approved)]),
            h("td", {}, [cell(e?.location)]),
            h("td", {}, [cell(e?.release)]),
            h("td", {}, [cell(e?.licence)]),
            h("td", {}, [cell(e?.report)]),
          ]);
        }),
      ),
    ]),
    h("p", { class: "text-sm" }, [t.label("pay.sod")]),
    reviewSection(env, t, f, r, reload),
    back,
  ]);
  return true;
}

/** The payment pages, each with its route below `/app/`. */
export const PAYMENT_PAGES: readonly JudgingPage[] = [
  { route: idRoute("pay.list", "/app/grants/{proposal}/payments", ["proposal"]), mount: (env, p) => mountList(env, p) },
  { route: idRoute("pay.new", "/app/grants/{proposal}/payments/new", ["proposal"]), mount: (env, p) => mountForm(env, p) },
  { route: idRoute("pay.one", "/app/grants/{proposal}/payments/{request}", ["proposal", "request"]), mount: (env, p) => mountRequest(env, p) },
  { route: idRoute("pay.resubmit", "/app/grants/{proposal}/payments/{request}/resubmit", ["proposal", "request"]), mount: (env, p) => mountForm(env, p) },
];
