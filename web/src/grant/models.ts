// The read models and request bodies of the M5 post-grant screens
// (lanes L-UI1 and L-UI2; M5 design sections 5 and 6).
//
// The spellings follow `fstp-api-core` `grant.rs` (replies) and
// `forms.rs` (bodies). Decoders read values that `JSON.parse` gave and
// return null for a value they do not accept, so a page shows nothing
// from an answer it cannot read. Amounts are ADR-006 strings the cell
// formatted. The browser never computes money (ADR-006, I-86): a body
// carries the amount the person typed, and the cell decides.
//
// M5 reads follow-up: `grant.overview` names the plan and its milestones
// with the cell's paid, pending and available sums (R-PR-07, I-58). The
// decoder still accepts an overview without them, and the pages then ask
// for the numbers. `grant.list_mine` and `contract.awaiting_me` list the
// caller's grants and the contracts awaiting the caller's signature.

import type { DeclarationWording } from "../applicant/wire.js";
import { parseAmount } from "../core/money.js";

type Rec = Readonly<Record<string, unknown>>;

/** A decimal id, as the server spells ids. */
const ID = /^(0|[1-9][0-9]{0,38})$/;

/** Whether `s` is a canonical decimal id. */
export function isIdText(s: unknown): s is string {
  return typeof s === "string" && ID.test(s);
}

function rec(v: unknown): Rec | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Rec) : null;
}

function amount(v: unknown): v is string {
  return typeof v === "string" && parseAmount(v, "EUR").ok;
}

function text(v: unknown): v is string {
  return typeof v === "string";
}

function count(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function hex64(v: unknown): v is string {
  return typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
}

function nullOr<T>(v: unknown, ok: (x: unknown) => x is T): T | null | undefined {
  if (v === null) {
    return null;
  }
  return ok(v) ? v : undefined;
}

function each<T>(v: unknown, f: (x: unknown) => T | null): readonly T[] | null {
  if (!Array.isArray(v)) {
    return null;
  }
  const out: T[] = [];
  for (const x of v as readonly unknown[]) {
    const y = f(x);
    if (y === null) {
      return null;
    }
    out.push(y);
  }
  return Object.freeze(out);
}

// ---------------------------------------------------------------------------
// grant.overview
// ---------------------------------------------------------------------------

/** One milestone of the agreed plan, when the cell names it. */
export interface MilestoneInfo {
  readonly milestone: string;
  readonly amount: string;
  readonly paid: string | null;
  readonly due: string | null;
  /** What pending requests hold, as the cell computed it. */
  readonly pending: string | null;
  /** What a new request may still claim (I-58), as the cell computed it. */
  readonly available: string | null;
  /** Whether the programme manager closed the milestone. */
  readonly closed: boolean;
}

/** `grant.overview`. */
export interface Overview {
  readonly proposal: string;
  readonly state: string;
  readonly determination: string | null;
  readonly amount: string | null;
  readonly paid: string;
  readonly contract: string | null;
  readonly requests: number;
  /** The agreed plan, when the cell names it. */
  readonly agreedPlan: string | null;
  readonly milestones: readonly MilestoneInfo[];
}

function milestoneInfo(v: unknown): MilestoneInfo | null {
  const o = rec(v);
  if (o === null || !isIdText(o["milestone"]) || !amount(o["amount"])) {
    return null;
  }
  const paid = nullOr(o["paid"], amount);
  const due = nullOr(o["due"], text);
  const pending = o["pending"] === undefined ? null : nullOr(o["pending"], amount);
  const available = o["available"] === undefined ? null : nullOr(o["available"], amount);
  const closed = o["closed"] === undefined ? false : o["closed"];
  if (paid === undefined || due === undefined || pending === undefined || available === undefined || typeof closed !== "boolean") {
    return null;
  }
  return Object.freeze({ milestone: o["milestone"], amount: o["amount"], paid, due, pending, available, closed });
}

/** Decodes `grant.overview`. */
export function decodeOverview(v: unknown): Overview | null {
  const o = rec(v);
  if (o === null || !isIdText(o["proposal"]) || !text(o["state"]) || !amount(o["paid"]) || !count(o["requests"])) {
    return null;
  }
  const determination = nullOr(o["determination"], isIdText);
  const amt = nullOr(o["amount"], amount);
  const contract = nullOr(o["contract"], isIdText);
  const plan = o["plan"] === undefined ? null : nullOr(o["plan"], isIdText);
  const ms = o["milestones"] === undefined ? Object.freeze([]) : each(o["milestones"], milestoneInfo);
  if (determination === undefined || amt === undefined || contract === undefined || plan === undefined || ms === null) {
    return null;
  }
  return Object.freeze({
    proposal: o["proposal"],
    state: o["state"],
    determination,
    amount: amt,
    paid: o["paid"],
    contract,
    requests: o["requests"],
    agreedPlan: plan,
    milestones: ms,
  });
}

// grant.list_mine and contract.awaiting_me (M5 reads follow-up)
// ---------------------------------------------------------------------------

/** Why a grant is in the caller's list: the rule of `grant.overview` that admits the caller. */
export const GRANT_VIA = ["team", "former_team", "programme_manager", "finance_approver", "payment_releaser", "contract_signatory", "auditor", "assigned_reviewer"] as const;
export type GrantVia = (typeof GRANT_VIA)[number];

/** One grant of `grant.list_mine`. */
export interface GrantRow {
  readonly proposal: string;
  readonly call: string | null;
  readonly state: string;
  readonly amount: string | null;
  readonly paid: string;
  readonly contract: string | null;
  readonly via: GrantVia;
}

function grantRow(v: unknown): GrantRow | null {
  const o = rec(v);
  if (o === null || !isIdText(o["proposal"]) || !text(o["state"]) || !amount(o["paid"])) {
    return null;
  }
  const via = o["via"];
  const call = nullOr(o["call"], isIdText);
  const amt = nullOr(o["amount"], amount);
  const contract = nullOr(o["contract"], isIdText);
  if (typeof via !== "string" || !(GRANT_VIA as readonly string[]).includes(via) || call === undefined || amt === undefined || contract === undefined) {
    return null;
  }
  return Object.freeze({ proposal: o["proposal"], call, state: o["state"], amount: amt, paid: o["paid"], contract, via: via as GrantVia });
}

/** Decodes `grant.list_mine`. */
export function decodeGrantList(v: unknown): readonly GrantRow[] | null {
  return each(v, grantRow);
}

/** One contract version awaiting the caller's signature (`contract.awaiting_me`). */
export interface ToSignRow {
  readonly proposal: string;
  readonly contract: string;
  readonly version: number;
  readonly field: string;
  readonly role: string;
  readonly state: "sent" | "signed_by_grantee";
  readonly digest: string | null;
}

function toSignRow(v: unknown): ToSignRow | null {
  const o = rec(v);
  if (o === null || !isIdText(o["proposal"]) || !isIdText(o["contract"]) || !count(o["version"]) || !text(o["field"]) || !text(o["role"])) {
    return null;
  }
  const state = o["state"];
  const digest = nullOr(o["digest"], hex64);
  if ((state !== "sent" && state !== "signed_by_grantee") || digest === undefined) {
    return null;
  }
  return Object.freeze({ proposal: o["proposal"], contract: o["contract"], version: o["version"], field: o["field"], role: o["role"], state, digest });
}

/** `grant.determination_view`: what the assigned reviewer needs to determine the amount (R-NG-03). */
export interface DeterminationView {
  readonly proposal: string;
  readonly state: string;
  readonly determination: string | null;
  /** The plan the determination starts from, as `agreedPlan` of the overview. */
  readonly agreedPlan: string | null;
  readonly planTotal: string | null;
  readonly granted: string | null;
}

/** Decodes `grant.determination_view`. */
export function decodeDetermination(v: unknown): DeterminationView | null {
  const o = rec(v);
  if (o === null || !isIdText(o["proposal"]) || !text(o["state"])) {
    return null;
  }
  const determination = nullOr(o["determination"], isIdText);
  const plan = nullOr(o["plan"], isIdText);
  const total = nullOr(o["plan_total"], amount);
  const granted = nullOr(o["granted"], amount);
  if (determination === undefined || plan === undefined || total === undefined || granted === undefined) {
    return null;
  }
  return Object.freeze({ proposal: o["proposal"], state: o["state"], determination, agreedPlan: plan, planTotal: total, granted });
}

/** Decodes `contract.awaiting_me`. */
export function decodeToSign(v: unknown): readonly ToSignRow[] | null {
  return each(v, toSignRow);
}

// ---------------------------------------------------------------------------
// contract.view
// ---------------------------------------------------------------------------

/** One party of a contract version, by field and role (I-86). */
export interface Party {
  readonly field: string;
  readonly role: "lead" | "team_member" | "guardian" | "signatory";
  readonly signed: boolean;
  readonly mine: boolean;
}

/** One version of a contract. */
export interface Version {
  readonly version: number;
  readonly state: string;
  readonly parties: readonly Party[];
  readonly revisions: number;
  readonly digest: string | null;
  readonly open_changes: readonly number[];
}

/** `contract.view`. */
export interface ContractView {
  readonly proposal: string;
  readonly contract: string | null;
  readonly status: string | null;
  readonly versions: readonly Version[];
  /**
   * The applicant declaration a lead who still has to sign must make
   * (`contracts.md` Declaration at signature), or `undefined` when none is sent.
   */
  readonly declaration: DeclarationWording | undefined;
}

/** `{version, text}`: `undefined` when absent, null when malformed. */
function declarationWording(v: unknown): DeclarationWording | undefined | null {
  if (v === undefined) {
    return undefined;
  }
  const o = rec(v);
  if (o === null || !count(o["version"]) || o["version"] < 1 || !text(o["text"]) || o["text"] === "") {
    return null;
  }
  return Object.freeze({ version: o["version"], text: o["text"] });
}

const ROLES: readonly string[] = ["lead", "team_member", "guardian", "signatory"];

function party(v: unknown): Party | null {
  const o = rec(v);
  if (o === null || !text(o["field"]) || typeof o["role"] !== "string" || !ROLES.includes(o["role"])) {
    return null;
  }
  if (typeof o["signed"] !== "boolean" || typeof o["mine"] !== "boolean") {
    return null;
  }
  return Object.freeze({ field: o["field"], role: o["role"] as Party["role"], signed: o["signed"], mine: o["mine"] });
}

function version(v: unknown): Version | null {
  const o = rec(v);
  if (o === null || !count(o["version"]) || !text(o["state"]) || !count(o["revisions"])) {
    return null;
  }
  const parties = each(o["parties"], party);
  const digest = nullOr(o["digest"], hex64);
  const open = each(o["open_changes"], (x) => (count(x) ? x : null));
  if (parties === null || digest === undefined || open === null) {
    return null;
  }
  return Object.freeze({
    version: o["version"],
    state: o["state"],
    parties,
    revisions: o["revisions"],
    digest,
    open_changes: open,
  });
}

/** Decodes `contract.view`. */
export function decodeContract(v: unknown): ContractView | null {
  const o = rec(v);
  if (o === null || !isIdText(o["proposal"])) {
    return null;
  }
  const contract = nullOr(o["contract"], isIdText);
  const status = nullOr(o["status"], text);
  const versions = each(o["versions"], version);
  const declaration = declarationWording(o["declaration"]);
  if (contract === undefined || status === undefined || versions === null || declaration === null) {
    return null;
  }
  return Object.freeze({ proposal: o["proposal"], contract, status, versions, declaration });
}

// ---------------------------------------------------------------------------
// payment.status, payment.queue, report.list
// ---------------------------------------------------------------------------

/** The statuses of `payment-requests.md`. */
export const REQUEST_STATUSES = [
  "DRAFT",
  "SUBMITTED",
  "CHECKS_FAILED",
  "UNDER_REVIEW",
  "CHANGES_REQUESTED",
  "ACCEPTED",
  "PAYMENT_APPROVED",
  "RELEASED",
  "PAID",
  "REJECTED",
  "WITHDRAWN",
  "CLOSED",
] as const;

/** One line of a payment request. */
export interface Line {
  readonly line: string;
  readonly milestone: string;
  readonly requested: string;
  readonly approved: string | null;
}

/** Where the committee stands on the deliverables of one milestone of a request. */
export const DELIVERABLE_STATUSES = ["open", "accepted", "not_required", "changes_requested", "rejected", "unknown"] as const;

/** The committee outcome on the deliverables of one milestone of a request (R-PR-13). */
export interface DeliverableRow {
  readonly milestone: string;
  readonly status: (typeof DELIVERABLE_STATUSES)[number];
  /** The reviewers who accepted them so far. */
  readonly acceptances: number;
  /** The acceptances the programme asks for. 0 when it has no committee review. */
  readonly needed: number;
  /** Whether the caller accepted them, so they decide nothing more here. False when the cell sent nothing. */
  readonly accepted_by_me: boolean;
  /** Why they were returned or rejected. The cell sends it to the grantee's team only. */
  readonly reason: string | null;
  /** Whether a recorded reason could not be loaded now, so trying again may show it. False when the cell sent nothing. */
  readonly reason_failed: boolean;
}

/** One payment request of a grant. */
export interface RequestRow {
  readonly request: string;
  readonly proposal: string;
  readonly status: (typeof REQUEST_STATUSES)[number];
  readonly kind: "milestone" | "hardship";
  readonly submission_checks: boolean;
  readonly acceptance_checks: boolean;
  readonly lines: readonly Line[];
  /** One row per milestone of the request. Empty when the cell sent none. */
  readonly deliverables: readonly DeliverableRow[];
  /** Whether the FSTP coordinator accepted the milestones (R-PR-14). False when the cell sent nothing. */
  readonly milestones_accepted: boolean;
}

function line(v: unknown): Line | null {
  const o = rec(v);
  if (o === null || !isIdText(o["line"]) || !isIdText(o["milestone"]) || !amount(o["requested"])) {
    return null;
  }
  const approved = nullOr(o["approved"], amount);
  return approved === undefined
    ? null
    : Object.freeze({ line: o["line"], milestone: o["milestone"], requested: o["requested"], approved });
}

function deliverableRow(v: unknown): DeliverableRow | null {
  const o = rec(v);
  if (o === null || !isIdText(o["milestone"]) || !count(o["acceptances"]) || !count(o["needed"])) {
    return null;
  }
  const status = (DELIVERABLE_STATUSES as readonly unknown[]).includes(o["status"])
    ? (o["status"] as DeliverableRow["status"])
    : null;
  const mine = o["accepted_by_me"] === undefined ? false : o["accepted_by_me"];
  const reason = o["reason"] === undefined ? null : nullOr(o["reason"], text);
  const failed = o["reason_failed"] === undefined ? false : o["reason_failed"];
  return status === null || typeof mine !== "boolean" || typeof failed !== "boolean" || reason === undefined
    ? null
    : Object.freeze({ milestone: o["milestone"], status, acceptances: o["acceptances"], needed: o["needed"], accepted_by_me: mine, reason, reason_failed: failed });
}

function requestRow(v: unknown): RequestRow | null {
  const o = rec(v);
  if (o === null || !isIdText(o["request"]) || !isIdText(o["proposal"])) {
    return null;
  }
  const status = (REQUEST_STATUSES as readonly unknown[]).includes(o["status"]) ? (o["status"] as RequestRow["status"]) : null;
  const kind = o["kind"] === "milestone" || o["kind"] === "hardship" ? o["kind"] : null;
  const lines = each(o["lines"], line);
  const deliverables = o["deliverables"] === undefined ? [] : each(o["deliverables"], deliverableRow);
  const accepted = o["milestones_accepted"] === undefined ? false : o["milestones_accepted"];
  if (
    status === null ||
    kind === null ||
    lines === null ||
    deliverables === null ||
    typeof accepted !== "boolean" ||
    typeof o["submission_checks"] !== "boolean" ||
    typeof o["acceptance_checks"] !== "boolean"
  ) {
    return null;
  }
  return Object.freeze({
    request: o["request"],
    proposal: o["proposal"],
    status,
    kind,
    submission_checks: o["submission_checks"],
    acceptance_checks: o["acceptance_checks"],
    lines,
    deliverables,
    milestones_accepted: accepted,
  });
}

/** Decodes `payment.status`. */
export function decodePayments(v: unknown): readonly RequestRow[] | null {
  return each(v, requestRow);
}

/** What the caller does with a queued request. */
export type QueueTask = "review" | "accept" | "approve" | "release" | "confirm";

/** One item of the caller's payment work queue. */
export interface QueueRow {
  readonly task: QueueTask;
  readonly request: RequestRow;
}

/** Decodes `payment.queue`. */
export function decodeQueue(v: unknown): readonly QueueRow[] | null {
  return each(v, (x) => {
    const o = rec(x);
    if (o === null) {
      return null;
    }
    const t = o["task"];
    const task = t === "review" || t === "accept" || t === "approve" || t === "release" || t === "confirm" ? t : null;
    const request = requestRow(o["request"]);
    return task === null || request === null ? null : Object.freeze({ task, request });
  });
}

/** One funder report of a programme. */
export interface ReportRow {
  readonly report: string;
  readonly kind: string;
  readonly call: string | null;
  readonly programme: string | null;
  readonly document: string;
  readonly template: string;
  readonly generatedByMe: boolean;
  readonly approved: boolean;
}

/** Decodes `report.list`. */
export function decodeReports(v: unknown): readonly ReportRow[] | null {
  return each(v, (x) => {
    const o = rec(x);
    if (o === null || !isIdText(o["report"]) || !text(o["kind"]) || !hex64(o["document"]) || !text(o["template"])) {
      return null;
    }
    const call = nullOr(o["call"], isIdText);
    const programme = nullOr(o["programme"], isIdText);
    if (call === undefined || programme === undefined) {
      return null;
    }
    if (typeof o["generated_by_me"] !== "boolean" || typeof o["approved"] !== "boolean") {
      return null;
    }
    return Object.freeze({
      report: o["report"],
      kind: o["kind"],
      call,
      programme,
      document: o["document"],
      template: o["template"],
      generatedByMe: o["generated_by_me"],
      approved: o["approved"],
    });
  });
}

/** One programme whose funder reports the caller reads (`report.programmes`, R-RP-03). */
export interface ReportProgramme {
  readonly id: string;
  readonly name: string;
}

/** Decodes `report.programmes`. */
export function decodeReportProgrammes(v: unknown): readonly ReportProgramme[] | null {
  return each(v, (x) => {
    const o = rec(x);
    if (o === null || !isIdText(o["id"]) || !text(o["name"])) {
      return null;
    }
    return Object.freeze({ id: o["id"], name: o["name"] });
  });
}

/** The `{redirect}` of a vault ticket op. */
export function decodeRedirect(v: unknown): string | null {
  const o = rec(v);
  return o !== null && typeof o["redirect"] === "string" ? o["redirect"] : null;
}

/** An id the cell drew, such as `{contract}` or `{report}`, named `key`. */
export function decodeDrawn(v: unknown, key: string): string | null {
  const o = rec(v);
  return o !== null && isIdText(o[key]) ? o[key] : null;
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

/** A body, or the reason there is none. */
export type Built<T> = { readonly ok: true; readonly value: T } | { readonly ok: false };

const BAD: { readonly ok: false } = Object.freeze({ ok: false });

function good<T>(value: T): Built<T> {
  return Object.freeze({ ok: true, value });
}

/** A free text of the body: not blank. */
function filled(s: string): boolean {
  return s.trim() !== "";
}

/** `grant.determine_amount` (R-NG-03, I-13). */
export function determineBody(
  plan: string,
  deductions: readonly { readonly amount: string; readonly reason: string }[],
): Built<Rec> {
  if (!isIdText(plan) || deductions.some((d) => !amount(d.amount) || !filled(d.reason))) {
    return BAD;
  }
  return good({
    agreed: plan,
    currency: "EUR",
    deductions: deductions.map((d) => ({ amount: d.amount, reason: d.reason.trim() })),
  });
}

/** The body of `grant.accept` and `grant.approve`: they name the current determination (NOTE 9). */
export function determinationBody(determination: string): Rec {
  return { determination };
}

/** A body with one reason, or null when the reason is blank. */
export function reasonBody(reason: string): Rec | null {
  return filled(reason) ? { reason: reason.trim() } : null;
}

/** `milestone.close`: the reason is required. */
export function closeBody(reason: string): Rec | null {
  return reasonBody(reason);
}

/** A clause number: a whole number from 1. */
export function parseClause(s: string): number | null {
  if (!/^[1-9][0-9]{0,8}$/.test(s.trim())) {
    return null;
  }
  return Number(s.trim());
}

/** `contract.propose_change` (R-CT-04). */
export function changeBody(clause: number, body: string): Rec {
  return { clause, text: body.trim() };
}

/** `contract.decide_change`. */
export function decideBody(accept: boolean): Rec {
  return { accept };
}

/** The signature routes of P-30, in cascade order. */
export const ROUTES = ["wallet_qes", "qtsp_remote_qes", "advanced"] as const;

/** One signature route. */
export type Route = (typeof ROUTES)[number];

/**
 * The applicant declaration a lead makes again when signing: the contract
 * version it is made for, and the wording version shown (R-SB-05).
 */
export interface Declared {
  readonly version: number;
  readonly wording: number;
}

/**
 * `contract.sign`. A lead passes the declaration they confirmed
 * (`contracts.md` Declaration at signature); every other party passes `null`.
 */
export function signBody(route: Route, declared: Declared | null): Rec {
  return declared === null ? { route } : { route, declaration: { version: declared.version, wording: declared.wording } };
}

/** `contract.approve_advanced` (P-30 step 3): the party and a recorded reason. */
export function advancedBody(party: string, reason: string): Built<Rec> {
  return party.trim() !== "" && filled(reason) ? good({ party: party.trim(), reason: reason.trim() }) : BAD;
}

/** The evidence of one payment line (P-34). */
export interface Evidence {
  readonly location: string;
  readonly release: string;
  readonly licence: string;
  readonly report: string;
}

/** One line of a payment body. */
export interface LineBody {
  readonly milestone: string;
  readonly amount: string;
  readonly evidence: Evidence;
}

/** A payment line (I-58, R-PR-07). */
export function lineBody(milestone: string, amt: string, e: Evidence): Built<LineBody> {
  if (!isIdText(milestone) || !amount(amt)) {
    return BAD;
  }
  if (![e.location, e.release, e.licence, e.report].every(filled)) {
    return BAD;
  }
  return good({
    milestone,
    amount: amt,
    evidence: { location: e.location.trim(), release: e.release.trim(), licence: e.licence.trim(), report: e.report.trim() },
  });
}

/** `payment.submit` and `payment.resubmit`: a milestone claim. */
export function paymentBody(lines: readonly LineBody[]): Rec {
  return { kind: { type: "Milestone" }, currency: "EUR", lines };
}

/** `payment.review_line` (I-32): the approved amount, and a reason when it is lower. */
export function reviewBody(approved: string, reason: string): Rec {
  return filled(reason) ? { approved, currency: "EUR", reason: reason.trim() } : { approved, currency: "EUR" };
}

/** The committee outcomes a reviewer can record on a milestone's deliverables. */
export type DeliverableChoice = "accept" | "changes" | "reject";

/**
 * `payment.decide_deliverables` (R-PR-13): an acceptance, or a return or a rejection with its
 * reason. Null when a return or a rejection has no reason.
 */
export function deliverablesBody(choice: DeliverableChoice, reason: string): Rec | null {
  if (choice === "accept") {
    return { outcome: { type: "Accepted" } };
  }
  if (!filled(reason)) {
    return null;
  }
  const type = choice === "changes" ? "ChangesRequested" : "Rejected";
  return { outcome: { type, reason: reason.trim() } };
}

/** The milestones of `lines` with a line approved above zero. Only these need accepted deliverables (I-98). */
function paidMilestones(lines: readonly Line[]): ReadonlySet<string> {
  return new Set(lines.filter((l) => l.approved !== null && !/^0+(\.0+)?$/.test(l.approved)).map((l) => l.milestone));
}

/**
 * I-98: whether every milestone with a line approved above zero has accepted deliverables, or
 * needs no acceptance because the programme has no committee review, and none has rejected ones.
 */
export function deliverablesReady(r: RequestRow): boolean {
  if (r.deliverables.some((d) => d.status === "rejected")) {
    return false;
  }
  return [...paidMilestones(r.lines)].every((m) => r.deliverables.some((d) => d.milestone === m && (d.status === "accepted" || d.needed === 0)));
}

/** A decision the assigned reviewer recorded on a request. */
export type ReviewerStep =
  | { readonly type: "line"; readonly line: string; readonly approved: string }
  | { readonly type: "changes" }
  | { readonly type: "deliverables"; readonly milestone: string; readonly choice: DeliverableChoice };

/** Who acts on a request after the reviewer's decision closed its review, or `zero` when nothing is left to pay. */
export type ReviewerNext = "grantee" | "rejected" | "zero" | "reviewer" | "coordinator";

/**
 * Who acts next once `step` closed the review of `r`, the request as the reviewer last read it
 * (R-PR-08, R-PR-13, R-PR-14). `null` when the step does not explain the closing, such as a
 * line left open because the acceptance checks failed (I-32).
 */
export function reviewerNext(r: RequestRow, step: ReviewerStep): ReviewerNext | null {
  if (step.type === "changes" || (step.type === "deliverables" && step.choice === "changes")) {
    return "grantee";
  }
  if ((step.type === "deliverables" && step.choice === "reject") || r.deliverables.some((d) => d.status === "rejected")) {
    return "rejected";
  }
  const lines = r.lines.map((l) => (step.type === "line" && l.line === step.line ? { ...l, approved: step.approved } : l));
  if (!r.acceptance_checks || lines.some((l) => l.approved === null)) {
    return null;
  }
  const paid = paidMilestones(lines);
  if (paid.size === 0) {
    return "zero";
  }
  const short = r.deliverables.some((d) => {
    const mine = step.type === "deliverables" && step.milestone === d.milestone ? 1 : 0;
    return paid.has(d.milestone) && d.status !== "accepted" && d.acceptances + mine < d.needed;
  });
  return short ? "reviewer" : "coordinator";
}

/** Whether `s` is an ADR-006 EUR amount. */
export function isAmountText(s: string): boolean {
  return amount(s);
}

/** Canonical JSON text of a body: members sorted, as the cell takes it (RFC 8785). */
export function canonicalBody(v: unknown): unknown {
  if (Array.isArray(v)) {
    return (v as readonly unknown[]).map(canonicalBody);
  }
  if (typeof v === "object" && v !== null) {
    const o = v as Rec;
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(o).sort()) {
      out[k] = canonicalBody(o[k]);
    }
    return out;
  }
  return v;
}

/** The evidence of one line, as the lead gave it (R-PR-01). A text the cell did not keep is null. */
export interface LineEvidence {
  readonly line: string;
  readonly location: string | null;
  readonly release: string | null;
  readonly licence: string | null;
  readonly report: string | null;
}

/** `payment.line_review_view`: a request with its evidence, for its assigned reviewer (R-PR-08) and the FSTP coordinator (R-PR-14). */
export interface LineReviewView {
  readonly request: RequestRow;
  /** Whether the caller has a review to give on it. Otherwise the view is read only. */
  readonly canDecide: boolean;
  readonly evidence: readonly LineEvidence[];
}

/** Decodes `payment.line_review_view`: a request row whose lines carry their evidence. */
export function decodeLineReview(v: unknown): LineReviewView | null {
  const request = requestRow(v);
  const o = rec(v);
  const lines = o === null ? null : each(o["lines"], (x) => {
    const l = rec(x);
    if (l === null || !isIdText(l["line"])) {
      return null;
    }
    const location = nullOr(l["location"], text);
    const release = nullOr(l["release"], text);
    const licence = nullOr(l["licence"], text);
    const report = nullOr(l["report"], text);
    if (location === undefined || release === undefined || licence === undefined || report === undefined) {
      return null;
    }
    return Object.freeze({ line: l["line"], location, release, licence, report });
  });
  const canDecide = o?.["can_decide"];
  if (request === null || lines === null || typeof canDecide !== "boolean") {
    return null;
  }
  return Object.freeze({ request, canDecide, evidence: lines });
}
