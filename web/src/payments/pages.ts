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

import { h, type Child } from "../core/dom.js";
import type { I18n, Label } from "../core/i18n.js";
import { frame, guarded, idRoute, problemText, readOp, selectEl, type JudgingPage } from "../reviewer/kit.js";
import {
  GRANT_PATHS,
  act,
  actionButton,
  anyObject,
  badge,
  buttonEl,
  can,
  facts,
  formEl,
  isVaultUrl,
  labels,
  link,
  onSubmit,
  rolesOrNull,
  section,
  textField,
  type Frame,
  type PageEnv,
} from "../grant/kit.js";
import {
  closeBody,
  decodeOverview,
  decodePayments,
  decodeLineReview,
  decodeRedirect,
  deliverablesBody,
  deliverablesReady,
  isAmountText,
  lineBody,
  paymentBody,
  reviewBody,
  reviewerNext,
  type DeliverableRow,
  type LineBody,
  type LineEvidence,
  type LineReviewView,
  type MilestoneInfo,
  type Overview,
  type RequestRow,
  type ReviewerStep,
} from "../grant/models.js";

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
 * the grant, when known, and the milestones it claims. The 64-bit
 * reference stays in the address and in `requestReference`.
 */
export function requestLabel(t: I18n, r: RequestRow, ordinal: number | null): Label {
  const ms = milestonesOf(r);
  const m = ms.join(", ");
  if (ordinal !== null) {
    return ms.length === 0 ? t.label("pay.request.n", { n: String(ordinal) }) : t.label(ms.length === 1 ? "pay.request.n_ms1" : "pay.request.n_msN", { n: String(ordinal), m });
  }
  if (ms.length === 0) {
    return t.label(r.kind === "hardship" ? "pay.request.hardship" : "pay.request.plain");
  }
  return t.label(ms.length === 1 ? "pay.request.ms1" : "pay.request.msN", { m });
}

/** The muted reference line of a request, for a person who needs the number. */
function requestReference(t: I18n, r: RequestRow): HTMLElement {
  return h("p", { class: "text-sm", id: "pay-reference" }, [t.label("pay.request.ref", { id: r.request })]);
}

/**
 * The amount of each line, as the cell wrote it: the approved one once the line is decided, or
 * the requested one before. The browser adds nothing up (ADR-006).
 */
export function lineAmounts(t: I18n, r: RequestRow): Label[] {
  return r.lines.map((l) =>
    l.approved === null ? t.label("pay.request.line_requested", { m: l.milestone, amount: l.requested }) : t.label("pay.request.line_approved", { m: l.milestone, amount: l.approved }),
  );
}

/** The position (from 1) of `request` among `rows`, ordered by reference. */
function ordinalOf(rows: readonly RequestRow[], request: string): number {
  const ids = rows.map((x) => x.request).sort((a, b) => (a.length === b.length ? (a < b ? -1 : 1) : a.length - b.length));
  return ids.indexOf(request) + 1;
}

function total(t: I18n, r: RequestRow): HTMLElement[] {
  return r.lines.map((l) => h("div", {}, [`${l.milestone}: ${l.requested}`, l.approved === null ? "" : ` (${t.label("pay.detail.line_approved")} ${l.approved})`]));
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

// ---------------------------------------------------------------------------
// The status list
// ---------------------------------------------------------------------------

async function mountList(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const f = frame(env, t, t.label("pay.list.title", { id: proposal }));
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
      body.push(h("p", {}, [link(GRANT_PATHS.paymentNew(proposal), t.label("pay.list.new"))]));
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
      body.push(h("p", { id: "pay-none" }, [t.label("pay.list.none")]));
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
  readonly milestone: HTMLInputElement | HTMLSelectElement;
  readonly amount: HTMLInputElement;
  readonly location: HTMLInputElement;
  readonly release: HTMLInputElement;
  readonly licence: HTMLInputElement;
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
  const args = { id: m.milestone, amount: m.amount, due: m.due ?? "-" };
  if (m.closed) {
    return t.label("pay.form.milestone_option_closed", args);
  }
  return m.available === null ? t.label("pay.form.milestone_option", args) : t.label("pay.form.milestone_option_available", { ...args, available: m.available });
}

function lineInputs(t: I18n, n: number, milestones: readonly MilestoneInfo[]): LineInputs {
  const k = String(n);
  let milestone: HTMLInputElement | HTMLSelectElement;
  let mroot: HTMLElement;
  if (milestones.length > 0) {
    milestone = selectEl(
      { id: `pay-milestone-${k}`, name: "milestone" },
      milestones.map((m) => h("option", { value: m.milestone }, [optionLabel(t, m)])),
    );
    mroot = h("div", { class: "fstp-field" }, [h("label", { for: `pay-milestone-${k}` }, [t.label("pay.form.milestone_pick", { n: k })]), milestone]);
  } else {
    const m = textField(`pay-milestone-${k}`, t.label("pay.form.milestone", { n: k }), { inputmode: "numeric" });
    milestone = m.control;
    mroot = m.root;
  }
  const amount = textField(`pay-amount-${k}`, t.label("pay.form.amount", { n: k }), { inputmode: "decimal" });
  const location = textField(`pay-location-${k}`, t.label("pay.form.location", { n: k }), { inputmode: "url" });
  const release = textField(`pay-release-${k}`, t.label("pay.form.release", { n: k }));
  const licence = textField(`pay-licence-${k}`, t.label("pay.form.licence", { n: k }));
  const report = textField(`pay-report-${k}`, t.label("pay.form.report", { n: k }));
  const fill = buttonEl(`pay-fill-${k}`, "button", t.label("pay.form.fill", { n: k }));
  fill.addEventListener("click", () => {
    const m = milestones.find((x) => x.milestone === milestone.value);
    const a = m === undefined ? null : available(m);
    if (a !== null) {
      amount.control.value = a;
    }
  });
  return {
    root: h("fieldset", { class: "card" }, [mroot, amount.root, ...(milestones.length > 0 ? [fill] : []), location.root, release.root, licence.root, report.root]),
    milestone,
    amount: amount.control,
    location: location.control,
    release: release.control,
    licence: licence.control,
    report: report.control,
  };
}

async function mountForm(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const resubmit = params["request"];
  const f = frame(env, t, resubmit === undefined ? t.label("pay.form.title", { id: proposal }) : t.label("pay.resubmit.title"));
  await guarded(f, async () => {
    const o = await readOp(env, "grant.overview", { proposal }, (v): v is Overview => decodeOverview(v) !== null);
    const milestones = o.ok ? (decodeOverview(o.data)?.milestones ?? []) : [];
    const rows: LineInputs[] = [];
    const slot = h("div", { id: "pay-lines" });
    const addRow = (): void => {
      const r = lineInputs(t, rows.length + 1, milestones);
      rows.push(r);
      slot.append(r.root);
    };
    addRow();
    const more = buttonEl("pay-add", "button", t.label("pay.form.add"));
    more.addEventListener("click", () => {
      if (rows.length < 8) {
        addRow();
      }
    });
    const submit = buttonEl("pay-submit", "submit", t.label("pay.form.submit"));
    const form = formEl("pay-form", [slot, more, h("p", { class: "text-sm" }, [t.label("pay.form.total_note")]), submit]);
    onSubmit(f, form, submit, async () => {
      f.clearAlert();
      const lines: LineBody[] = [];
      for (const [i, r] of rows.entries()) {
        const b = lineBody(r.milestone.value.trim(), r.amount.value.trim(), {
          location: r.location.value,
          release: r.release.value,
          licence: r.licence.value,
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
    });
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
  const b = actionButton(`pay-${key}-submit`, t.label(`pay.${key}.submit`), f, async () => {
    f.clearAlert();
    const a = await act(env, op, { request: r.request }, {}, anyObject);
    if (!a.ok) {
      f.problem(a.problem);
      return;
    }
    await reload();
    f.status(t.label(`pay.${key}.done`));
  });
  b.className = "fstp-primary";
  return section(`pay-${key}`, t.label(`pay.${key}.heading`), [h("p", {}, [t.label(`pay.${key}.intro`)]), b]);
}

/** Shows the request again, after the reviewer's decision `step` if one was recorded. */
type Recorded = (step?: ReviewerStep) => Promise<void>;

function reviewSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow, reload: Recorded): HTMLElement {
  const forms = r.lines.map((l, i) => {
    const n = { line: String(i + 1), m: l.milestone };
    const approved = textField(`pay-review-amount-${l.line}`, t.label("pay.review.approved", n), { inputmode: "decimal", value: l.requested });
    const reason = textField(`pay-review-reason-${l.line}`, t.label("pay.review.reason", n));
    const submit = buttonEl(`pay-review-submit-${l.line}`, "submit", t.label("pay.review.submit", n));
    const held = waitsForChecks(r, l.line);
    if (held) {
      submit.disabled = true;
    }
    const form = formEl(`pay-review-form-${l.line}`, [approved.root, reason.root, submit]);
    onSubmit(f, form, submit, async () => {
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
      await reload({ type: "line", line: l.line, approved: v });
      f.status(t.label("pay.review.done"));
    });
    return form;
  });
  const why = textField("pay-changes-reason", t.label("pay.changes.reason"));
  const ask = buttonEl("pay-changes-submit", "submit", t.label("pay.changes.submit"));
  const changes = formEl("pay-changes-form", [why.root, ask]);
  onSubmit(f, changes, ask, async () => {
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
    await reload({ type: "changes" });
    f.status(t.label("pay.changes.done"));
  });
  // I-32: while the acceptance run is not recorded, say so in plain words, and offer to look again.
  const running: Child[] = r.acceptance_checks
    ? []
    : [
        h("p", { id: "pay-review-checks-running", class: "fstp-alert", "data-callout": "checks-running" }, [t.label("pay.review.checks_running")]),
        actionButton("pay-review-recheck", t.label("pay.review.recheck"), f, reload),
      ];
  return section("pay-review", t.label("pay.review.heading"), [h("p", {}, [t.label("pay.review.intro")]), ...running, ...forms,h("h3", {}, [t.label("pay.changes.heading")]), changes]);
}

/** Where the committee review of one milestone's deliverables stands, in words (R-PR-13). */
function deliverableText(t: I18n, d: DeliverableRow): string {
  if (d.needed === 0 && d.status === "not_required") {
    return t.label("pay.deliverables.no_review");
  }
  if (d.needed === 0 && d.status === "accepted") {
    return t.label("pay.deliverables.accepted_before");
  }
  return d.status === "open" || d.status === "accepted"
    ? t.label(`pay.deliverables.${d.status}`, { n: String(d.acceptances), of: String(d.needed) })
    : t.label(`pay.deliverables.${d.status}`);
}

/** R-PR-13: the committee outcome on the deliverables of each milestone of the request, in words. */
function deliverablesTable(t: I18n, r: RequestRow): HTMLElement {
  return h("table", { id: "pay-deliverables-table" }, [
    h("caption", {}, [t.label("pay.deliverables.caption")]),
    h("thead", {}, [
      h("tr", {}, [
        h("th", { scope: "col" }, [t.label("pay.detail.line_milestone")]),
        h("th", { scope: "col" }, [t.label("pay.deliverables.col_status")]),
      ]),
    ]),
    h(
      "tbody",
      {},
      r.deliverables.map((d) =>
        h("tr", { "data-milestone": d.milestone, "data-deliverables": d.status }, [
          h("th", { scope: "row" }, [d.milestone]),
          h("td", {}, [
            deliverableText(t, d),
            // R-PR-13: the cell sends the reason to the grantee's team.
            ...(d.reason === null ? [] : [h("p", { "data-reason": "" }, [t.label("pay.deliverables.because", { reason: d.reason })])]),
            ...(d.reason_failed ? [h("p", { "data-reason-failed": "" }, [t.label("pay.deliverables.reason_failed")])] : []),
          ]),
        ]),
      ),
    ),
  ]);
}

/**
 * R-PR-13: the assigned reviewer's committee outcome on each milestone whose deliverables are
 * still open: accept them, ask for changes, or reject them, with a reason for the last two.
 * A milestone the caller accepted already offers nothing more (P-80).
 */
function deliverablesSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow, reload: Recorded): HTMLElement {
  const forms = decidable(r).map((d) => {
    const m = { m: d.milestone };
    const id = `pay-deliverables-choice-${d.milestone}`;
    const choice = selectEl({ id, name: "choice" }, [
      h("option", { value: "accept" }, [t.label("pay.deliverables.accept")]),
      h("option", { value: "changes" }, [t.label("pay.deliverables.changes")]),
      h("option", { value: "reject" }, [t.label("pay.deliverables.reject")]),
    ]);
    const pick = h("div", { class: "fstp-field" }, [h("label", { for: id }, [t.label("pay.deliverables.choice", m)]), choice]);
    const reason = textField(`pay-deliverables-reason-${d.milestone}`, t.label("pay.deliverables.reason", m));
    const submit = buttonEl(`pay-deliverables-submit-${d.milestone}`, "submit", t.label("pay.deliverables.submit", m));
    const form = formEl(`pay-deliverables-form-${d.milestone}`, [pick, reason.root, submit]);
    onSubmit(f, form, submit, async () => {
      f.clearAlert();
      const c = choice.value === "changes" || choice.value === "reject" ? choice.value : "accept";
      const b = deliverablesBody(c, reason.control.value);
      if (b === null) {
        f.alert(t.label("pay.deliverables.err"));
        return;
      }
      const a = await act(env, "payment.decide_deliverables", { request: r.request, milestone: d.milestone }, b, anyObject);
      if (!a.ok) {
        f.problem(a.problem);
        return;
      }
      await reload({ type: "deliverables", milestone: d.milestone, choice: c });
      f.status(t.label("pay.deliverables.done"));
    });
    return form;
  });
  return section("pay-deliverables", t.label("pay.deliverables.heading"), [h("p", {}, [t.label("pay.deliverables.intro")]), ...forms]);
}

/** The milestones of `r` whose deliverables the caller can still decide: none once the FSTP coordinator accepted them (I-99). */
function decidable(r: RequestRow): readonly DeliverableRow[] {
  return r.milestones_accepted ? [] : r.deliverables.filter((d) => d.status === "open" && !d.accepted_by_me);
}

/** Whether the deliverables of a milestone of `r` were rejected, so the request can only close. */
function deliverablesRejected(r: RequestRow): boolean {
  return r.deliverables.some((d) => d.status === "rejected");
}

function payeeSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow): HTMLElement {
  const b = actionButton("pay-payee-submit", t.label("pay.payee.submit"), f, async () => {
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
  });
  return section("pay-payee", t.label("pay.payee.heading"), [h("p", {}, [t.label("pay.payee.intro")]), b]);
}

function closeSection(env: PageEnv, t: I18n, f: Frame, r: RequestRow, reload: () => Promise<void>): HTMLElement {
  const reason = textField("pay-close-reason", t.label("pay.close.reason"));
  const submit = buttonEl("pay-close-submit", "submit", t.label("pay.close.submit"));
  const form = formEl("pay-close-form", [reason.root, submit]);
  onSubmit(f, form, submit, async () => {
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
  });
  return section("pay-close", t.label("pay.close.heading"), [form]);
}

/** Whether the lead can withdraw a request in `status`: every waiting status, until its release (`payment-requests.md` States). */
export function withdrawable(status: RequestRow["status"]): boolean {
  return ["SUBMITTED", "CHECKS_FAILED", "UNDER_REVIEW", "CHANGES_REQUESTED", "ACCEPTED", "PAYMENT_APPROVED"].includes(status);
}

/** What the assigned reviewer last read of the request on this page, and what they recorded since. */
interface Seen {
  request: RequestRow | null;
  step: ReviewerStep | null;
}

/** Reads `payment.line_review_view`: the request with the evidence of each line. */
function readLineReview(env: PageEnv, proposal: string, request: string) {
  return readOp(env, "payment.line_review_view", { proposal, request }, (x): x is LineReviewView => decodeLineReview(x) !== null);
}

/** The lines of the request, with the evidence of each when the caller reads it. */
function linesTable(t: I18n, r: RequestRow, evidence: readonly LineEvidence[] | null): HTMLElement {
  const cell = (s: string | null | undefined): string => (s === null || s === undefined || s === "" ? "-" : s);
  const columns = ["pay.detail.line_milestone", "pay.detail.line_requested", "pay.detail.line_approved"];
  const more = evidence === null ? [] : ["pay.reviewer.location", "pay.reviewer.release", "pay.reviewer.licence", "pay.reviewer.report"];
  return h("table", { id: "pay-lines-table" }, [
    h("caption", {}, [t.label("pay.detail.lines")]),
    h("thead", {}, [h("tr", {}, [...columns, ...more].map((c) => h("th", { scope: "col" }, [t.label(c)])))]),
    h(
      "tbody",
      {},
      r.lines.map((l) => {
        const e = evidence?.find((x) => x.line === l.line);
        const given = evidence === null ? [] : [e?.location, e?.release, e?.licence, e?.report];
        return h("tr", { "data-line": l.line }, [
          h("th", { scope: "row" }, [l.milestone]),
          h("td", {}, [l.requested]),
          h("td", {}, [l.approved ?? t.label("pay.detail.line_none")]),
          ...given.map((x) => h("td", {}, [cell(x)])),
        ]);
      }),
    ),
  ]);
}

async function mountRequest(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const id = params["request"] ?? "";
  const f = frame(env, t, t.label("pay.detail.title"));
  // R-PR-08: the assigned reviewer's line review view, if this page showed it.
  const seen: Seen = { request: null, step: null };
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
    // R-PR-14: a coordinator who also holds an Operations role reads this page, which has no
    // evidence, so it comes from the view the cell serves a coordinator. A refusal (I-03, or a
    // coordinator of another programme) leaves the page without it.
    const given = can(roles, "fstp_coordinator") ? await readLineReview(env, proposal, id) : null;
    const evidence = given?.ok === true ? (decodeLineReview(given.data)?.evidence ?? null) : null;
    const evidenceFailed: Child[] =
      given !== null && !given.ok && given.problem.kind !== "refused"
        ? [h("p", { id: "pay-evidence-failed", role: "alert" }, [t.label("pay.evidence.failed")]), actionButton("pay-evidence-retry", t.label("pay.reviewer.retry"), f, render)]
        : [];
    const body: Child[] = [
      h("p", {}, [link(GRANT_PATHS.payments(proposal), t.label("pay.detail.back"))]),
      requestReference(t, r),
      h("p", { id: "pay-status", "data-status": r.status }, [t.label("pay.detail.status"), ": ", statusBadge(t, r.status)]),
      facts([
        [t.label("pay.list.col_kind"), t.label(`pay.kind.${r.kind}`)],
        [t.label("pay.detail.checks"), checks(t, r)],
      ]),
      linesTable(t, r, evidence),
      ...evidenceFailed,
      ...(r.deliverables.length > 0 ? [deliverablesTable(t, r)] : []),
      ...(r.deliverables.some((d) => d.reason_failed) ? [actionButton("pay-reason-retry", t.label("pay.deliverables.retry"), f, render)] : []),
      h("p", { class: "text-sm" }, [t.label("pay.sod")]),
    ];
    if (r.status === "CHECKS_FAILED") {
      body.push(
        section("pay-checks-failed", t.label("pay.detail.checks_failed_title"), [
          h("p", {}, [t.label("pay.callout.checks_failed")]),
          h("p", { class: "text-sm" }, [t.label("pay.detail.checks_failed_intro")]),
          h("p", { id: "pay-checks-failed-who" }, [t.label("pay.detail.checks_failed_who")]),
        ]),
      );
    }
    const lead = can(roles, "applicant", proposal);
    if (lead && (r.status === "CHECKS_FAILED" || r.status === "CHANGES_REQUESTED")) {
      body.push(h("p", {}, [h("a", { id: "pay-resubmit", href: GRANT_PATHS.resubmit(proposal, r.request) }, [t.label("pay.detail.edit")])]));
    }
    if (lead && withdrawable(r.status)) {
      body.push(simple(env, t, f, "withdraw", "payment.withdraw", r, render));
    }
    if (r.status === "UNDER_REVIEW" && can(roles, "committee_member")) {
      body.push(reviewSection(env, t, f, r, render));
    }
    if (["UNDER_REVIEW", "ACCEPTED"].includes(r.status) && can(roles, "committee_member") && decidable(r).length > 0) {
      body.push(deliverablesSection(env, t, f, r, render));
    }
    if (r.status === "ACCEPTED" && can(roles, "finance_approver")) {
      // I-98, I-99: the approval opens once the committee accepted the deliverables and the
      // FSTP coordinator then accepted the milestones (R-PR-14). Rejected deliverables close it
      // for good, so finance reads why instead of a wait (R-PR-13).
      body.push(
        deliverablesRejected(r)
          ? h("p", { id: "pay-approve-waits", "data-callout": "deliverables-rejected" }, [t.label("pay.deliverables.rejected_finance")])
          : !deliverablesReady(r)
          ? h("p", { id: "pay-approve-waits", "data-callout": "deliverables-open" }, [t.label("pay.deliverables.waits")])
          : !r.milestones_accepted
            ? h("p", { id: "pay-approve-waits", "data-callout": "milestones-open" }, [t.label("pay.milestones.waits")])
            : simple(env, t, f, "approve", "payment.approve", r, render),
      );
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
    const blocked = ["UNDER_REVIEW", "ACCEPTED"].includes(r.status) && deliverablesRejected(r);
    if ((blocked || ["PAID", "REJECTED", "WITHDRAWN"].includes(r.status)) && can(roles, "programme_manager")) {
      body.push(closeSection(env, t, f, r, render));
    }
    f.show(body);
  };
  await guarded(f, render);
}

/**
 * The assigned reviewer's request page (R-PR-08, lane m5/polish-access). A committee member
 * reads no `payment.status`, so the page reads `payment.line_review_view`, which the cell
 * serves to the declared, conflict-free assigned reviewer while the request is UNDER_REVIEW,
 * or ACCEPTED while a milestone's deliverables wait for the committee (R-PR-13). It shows the
 * request with the same labels and chips as the full page, each line with its evidence, the
 * line review forms and the deliverables forms. Once the last decision is recorded the view
 * closes, and the page names who acts next. The FSTP coordinator reads the same view in every
 * status, with no form on it (R-PR-14). `true` when it rendered the page.
 */
async function reviewerFallback(
  env: PageEnv,
  t: I18n,
  f: Frame,
  proposal: string,
  id: string,
  seen: Seen,
  reload: () => Promise<void>,
): Promise<boolean> {
  const roles = await rolesOrNull();
  if (!can(roles, "committee_member") && !can(roles, "fstp_coordinator")) {
    return false;
  }
  const operations = link(GRANT_PATHS.operations, t.label("pay.reviewer.back"));
  // R-PR-08, SoD-12 (2026-11-13): the assigned reviewer also reads the grant overview.
  const back = h("p", {}, [
    operations,
    " · ",
    h("a", { id: "pay-reviewer-grant", href: GRANT_PATHS.grant(proposal) }, [t.label("pay.reviewer.grant", { id: proposal })]),
  ]);
  const v = await readLineReview(env, proposal, id);
  const view = v.ok ? decodeLineReview(v.data) : null;
  // A coordinator who also reviewed the request still reads it, but their review is over.
  if (view === null || (!view.canDecide && seen.request !== null)) {
    if (seen.request === null) {
      return false;
    }
    // R-PR-13: only a refusal says the view closed. A network or response failure says nothing
    // about who acts next, so the page confirms the decision and offers to read it again.
    if (!v.ok && v.problem.kind !== "refused") {
      f.show([
        ...(seen.step === null ? [] : [h("p", { id: "pay-review-recorded" }, [t.label("pay.reviewer.recorded")])]),
        h("p", { id: "pay-review-failed", role: "alert" }, [problemText(t, v.problem)]),
        actionButton("pay-review-retry", t.label("pay.reviewer.retry"), f, reload),
        back,
      ]);
      return true;
    }
    // R-PR-13, R-PR-14: the view closed after the caller's own decision, so name who acts next.
    // I-32: it also closes without one, when the acceptance checks failed or another reviewer
    // returned the request.
    const next = seen.step === null ? null : reviewerNext(seen.request, seen.step);
    f.show([
      next === null
        ? h("p", { id: "pay-review-left" }, [t.label("pay.reviewer.left")])
        : h("p", { id: "pay-review-next", "data-next": next }, [t.label(`pay.reviewer.next.${next}`)]),
      back,
    ]);
    return true;
  }
  const r = view.request;
  if (view.canDecide) {
    seen.request = r;
    seen.step = null;
  }
  const recorded: Recorded = (step) => {
    seen.step = step ?? null;
    return reload();
  };
  f.retitle(requestLabel(t, r, null));
  f.show([
    view.canDecide ? back : h("p", {}, [operations]),
    requestReference(t, r),
    h("p", { id: "pay-status", "data-status": r.status }, [t.label("pay.detail.status"), ": ", statusBadge(t, r.status)]),
    h("p", {}, [t.label(view.canDecide ? "pay.reviewer.intro" : "pay.coordinator.intro")]),
    facts([
      [t.label("pay.list.col_kind"), t.label(`pay.kind.${r.kind}`)],
      [t.label("pay.detail.checks"), checks(t, r)],
    ]),
    linesTable(t, r, view.evidence),
    ...(view.canDecide ? [h("p", { class: "text-sm" }, [t.label("pay.sod")])] : []),
    ...(r.deliverables.length > 0 ? [deliverablesTable(t, r)] : []),
    ...(view.canDecide && r.status === "UNDER_REVIEW" ? [reviewSection(env, t, f, r, recorded)] : []),
    ...(view.canDecide && decidable(r).length > 0 ? [deliverablesSection(env, t, f, r, recorded)] : []),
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
