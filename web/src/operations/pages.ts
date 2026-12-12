// The operations pages (lane L-UI2; M5 design sections 5 and 6;
// `docs/design/10-post-grant-screens.md` "Mentor and operations homes"
// and "Funder reporting and audit"): the queues of the Operations roles
// and the funder reports of a programme.
//
// - The payment queue is the caller's own `payment.queue`: line review,
//   approval, release and confirmation, each only for the role that holds
//   it (SoD-04, SoD-12).
// - R-RP-03: a report stays a draft until a Financial signatory who did
//   not generate it approves it. The page shows the rule from the cell.
// - I-44: a generation that does not reconcile fails. The page shows the
//   rule and the way on.
// - R-RP-04: the platform submits nothing to the funder portal.

import { stateWords } from "../ui/format.js";
import { h, type Child } from "../core/dom.js";
import { programmeName } from "../creator/model.js";
import type { I18n, Label } from "../core/i18n.js";
import type { MyRoles } from "../home/model.js";
import { frame, guarded, idRoute, readOp, type JudgingPage } from "../reviewer/kit.js";
import { type FunderProfileView, periodWords, profilePanel } from "./profile.js";
import { GRANT_PATHS, act, anyObject, badge, can, labels, link, rolesOrNull, type Frame, type PageEnv } from "../grant/kit.js";
import {
  decodeDrawn,
  decodeGrantList,
  decodeQueue,
  decodeReportProgrammes,
  decodeReports,
  decodeToSign,
  isIdText,
  type GrantRow,
  type QueueRow,
  type ReportProgramme,
  type ReportRow,
  type ToSignRow,
} from "../grant/models.js";
import { requestLabel, statusBadge } from "../payments/pages.js";
import { contractStateBadge } from "../contract/pages.js";
import { isStateTag } from "../reviewer/kit.js";
import { countBadge, emptyState } from "../ui/feedback.js";
import { formEl, onSubmit, selectField } from "../ui/form.js";
import { button, buttonGroup } from "../ui/button.js";
import { section } from "../ui/layout.js";
import { factRows, linkRows, resourceList } from "../ui/list.js";

const TASKS = ["review", "approve", "release", "confirm"] as const;

function queueSection(t: I18n, rows: readonly QueueRow[]): HTMLElement {
  if (rows.length === 0) {
    return section({ id: "ops-queue", titleId: "ops-queue-heading", title: t.label("ops.queue.heading"), body: [emptyState({ icon: "hand-coins", title: t.label("ops.queue.none_title"), text: t.label("ops.queue.none"), attrs: { id: "ops-queue-none" } })] });
  }
  const groups: Child[] = [];
  for (const task of TASKS) {
    const mine = rows.filter((r) => r.task === task);
    if (mine.length === 0) {
      continue;
    }
    groups.push(
      h("h3", {}, [t.label(`ops.queue.task.${task}`), " ", countBadge({ count: mine.length, label: t.label("ops.queue.count", { n: String(mine.length) }) })]),
      resourceList({
        data: { "data-task": task },
        label: t.label(`ops.queue.task.${task}`),
        items: mine,
        item: (r) => ({
          data: { "data-request": r.request.request },
          title: `${requestLabel(t, r.request, null)} ${t.label("ops.queue.of_proposal", { proposal: r.request.proposal })}`,
          href: GRANT_PATHS.payment(r.request.proposal, r.request.request),
          actions: [statusBadge(t, r.request.status)],
        }),
        empty: { title: t.label("ops.queue.none_title"), text: t.label("ops.queue.none") },
      }),
    );
  }
  return section({ id: "ops-queue", titleId: "ops-queue-heading", title: t.label("ops.queue.heading"), body: groups });
}

/**
 * Whether the caller reads `report.programmes`: the programme manager, the auditor and the
 * Financial signatory (the `REPORT_READERS` of `fstp-access`, R-RP-03). Unknown roles read
 * it, and the cell refuses what it must (I-86).
 */
export function readsReportProgrammes(roles: MyRoles | null): boolean {
  return can(roles, "programme_manager") || can(roles, "auditor") || can(roles, "financial_signatory");
}

async function mountOperations(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f = frame(env, t, t.label("ops.title"));
  await guarded(f, async () => {
    const roles = await rolesOrNull();
    // The headings name the queues, so one line says the duty rule.
    const body: Child[] = [h("p", { class: "text-sm" }, [t.label("ops.sod")])];
    const q = await readOp(env, "payment.queue", {}, (v): v is readonly QueueRow[] => decodeQueue(v) !== null);
    if (q.ok) {
      body.push(queueSection(t, decodeQueue(q.data) ?? []));
    } else {
      f.problem(q.problem);
    }
    // M5 reads follow-up: the contract versions awaiting the caller's own signature. The cell
    // lists a version for the signatory only once the grantee side signed (P-30).
    const s = await readOp(env, "contract.awaiting_me", {}, (v): v is readonly ToSignRow[] => decodeToSign(v) !== null);
    const toSign = s.ok ? (decodeToSign(s.data) ?? []) : [];
    if (toSign.length > 0 || can(roles, "contract_signatory")) {
      body.push(
        section({ id: "ops-contracts", titleId: "ops-contracts-heading", title: t.label("ops.contracts.heading"), body: [
          h("p", {}, [t.label("ops.contracts.intro")]),
          resourceList({
            label: t.label("ops.contracts.heading"),
            items: toSign,
            item: (r) => ({
              data: { "data-contract": r.contract },
              title: t.label("ops.contracts.open", { id: r.proposal }),
              href: GRANT_PATHS.contract(r.proposal),
              actions: [contractStateBadge(t, r.state)],
            }),
            empty: { icon: "file-text", title: t.label("ops.contracts.none_title"), text: t.label("ops.contracts.none"), attrs: { id: "ops-contracts-none" } },
          }),
        ] }),
      );
    }
    // The grants the caller reads, each linked, so nobody types a proposal number.
    const g = await readOp(env, "grant.list_mine", {}, (v): v is readonly GrantRow[] => decodeGrantList(v) !== null);
    const grants = g.ok ? (decodeGrantList(g.data) ?? []) : [];
    if (grants.length > 0) {
      body.push(
        section({ id: "ops-grants", titleId: "ops-grants-heading", title: t.label("ops.grants.heading"), body: [
          resourceList({
            label: t.label("ops.grants.heading"),
            items: grants,
            item: (r) => ({
              data: { "data-grant": r.proposal },
              title: t.label("ops.grants.row", { id: r.proposal }),
              href: GRANT_PATHS.grant(r.proposal),
              actions: [badge(isStateTag(r.state) ? stateWords(r.state) : r.state, r.state)],
            }),
            empty: { title: t.label("ops.grants.heading"), text: "" },
          }),
        ] }),
      );
    }
    // Funder reports of each programme whose `report.list` admits the caller (R-RP-03).
    // `report.programmes` names them, so the tenant-wide Financial signatory, who holds
    // no programme binding, reaches them by clicking. When that read refuses, the
    // programmes of the caller's bindings stand in. The number form stays behind a disclosure.
    // Decided by Daniel on 2026-11-13: a person whose `report.list` refuses them, such as the
    // reviewer R1, gets no funder reports link. A judged refusal of `report.programmes` means
    // no programme. Only a failed read lets the programme manager and auditor bindings stand in.
    const bound = new Set(roles === null ? [] : roles.roles.map((b) => b.programme));
    const reporting = roles === null ? [] : roles.roles.filter((b) => b.role === "programme_manager" || b.role === "auditor").map((b) => b.programme);
    // Only a reader of `report.programmes` asks for it: the cell refuses everyone else, and
    // the refusal reached the console as a 403 for the contract signatory, the finance
    // approver, the payment releaser and the reviewer.
    const reportRole = readsReportProgrammes(roles);
    const rp = reportRole ? await readOp(env, "report.programmes", {}, (v): v is readonly ReportProgramme[] => decodeReportProgrammes(v) !== null) : null;
    const rows = rp?.ok === true ? (decodeReportProgrammes(rp.data) ?? []) : [];
    const listed = rp === null ? [] : rp.ok ? rows.map((p) => p.id) : rp.problem.kind === "refused" ? [] : reporting;
    // R-NF-04: each programme by its saved name, from this read or the
    // caller's roles, never by its number.
    const listedNames = new Map(rows.flatMap((p) => {
      const n = programmeName(null, p.name);
      return n === null ? [] : [[p.id, n] as const];
    }));
    const nameOf = (p: string): string => roles?.names.get(p) ?? listedNames.get(p) ?? t.label("ops.programme.unnamed");
    const programmes = [...new Set(listed)].sort((a, b) => (a.length === b.length ? (a < b ? -1 : 1) : a.length - b.length));
    // "Your programme" only where a binding names it; a tenant-wide role gets the plain label.
    const label = (p: string): Label => t.label(programmes.length === 1 && bound.has(p) ? "ops.reports.programme_only" : "ops.reports.programme", { name: nameOf(p) });
    if (programmes.length > 0 || reportRole) {
      body.push(
        section({ id: "ops-reports", titleId: "ops-reports-heading", title: t.label("ops.reports.heading"), body: [
          programmes.length === 0
            ? emptyState({ icon: "file-text", title: t.label("ops.reports.no_programme_title"), text: t.label("ops.reports.no_programme"), attrs: { id: "ops-reports-no-programme" } })
            : linkRows(programmes.map((p) => ({ href: GRANT_PATHS.reports(p), text: label(p), itemAttrs: { "data-programme": p } }))),
        ] }),
      );
    }
    f.show(body);
  });
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

/** The report kind that covers a reporting period; every other kind covers one call. */
const PERIODIC = "periodic_reporting_data";

/** One call a report can cover: its id for the request, and its title in words. */
export interface CallChoice {
  readonly call: string;
  readonly title: string;
}

/**
 * The calls of `programme` that a report can cover: the calls of the
 * caller's bindings in it, by their published titles, in id order. A
 * call with no title is left out, so the select never shows a number.
 */
export function callChoices(roles: MyRoles | null, programme: string): readonly CallChoice[] {
  if (roles === null) return [];
  const ids = [...new Set(roles.roles.filter((b) => b.programme === programme).flatMap((b) => b.calls))];
  ids.sort((a, b) => (a.length === b.length ? (a < b ? -1 : a > b ? 1 : 0) : a.length - b.length));
  return ids.flatMap((call) => {
    const title = roles.titles.get(call);
    return title === undefined ? [] : [{ call, title }];
  });
}

/** The kinds the generator offers: the profile's outputs that have a call or a period to cover. */
export function generatorKinds(view: FunderProfileView | null, calls: readonly CallChoice[]): readonly string[] {
  const outputs = view?.profile?.outputs ?? [];
  return outputs.filter((k) => (k === PERIODIC ? (view?.periods.length ?? 0) > 0 : calls.length > 0));
}

/** The request body for a kind and the chosen call or period, or null when the choice is missing. */
export function generateBody(kind: string, call: string, period: string): Record<string, string> | null {
  if (kind === PERIODIC) return isIdText(period) ? { kind, period } : null;
  return isIdText(call) ? { kind, call } : null;
}

/**
 * The title of each call the reports name: from the caller's roles, else
 * from the call's public read, which any reader may make. A call with no
 * title anywhere is left out, and its report says "One call".
 */
async function reportCallTitles(env: PageEnv, rows: readonly ReportRow[], calls: readonly CallChoice[]): Promise<ReadonlyMap<string, string>> {
  const titles = new Map(calls.map((c) => [c.call, c.title] as const));
  const missing = [...new Set(rows.flatMap((x) => (x.call === null || titles.has(x.call) ? [] : [x.call])))];
  for (const call of missing) {
    const r = await readOp(env, "calls.get", { call }, (v): v is { readonly title?: string } => typeof v === "object" && v !== null);
    const title = r.ok ? r.data.title : undefined;
    if (typeof title === "string" && title.trim() !== "") titles.set(call, title);
  }
  return titles;
}

/** The programme's saved name from `report.programmes`, for a reader whose roles do not name it. */
async function reportProgrammeName(env: PageEnv, roles: MyRoles | null, programme: string): Promise<string | null> {
  if (!readsReportProgrammes(roles)) return null;
  const rp = await readOp(env, "report.programmes", {}, (v): v is readonly ReportProgramme[] => decodeReportProgrammes(v) !== null);
  const row = rp.ok ? (decodeReportProgrammes(rp.data) ?? []).find((p) => p.id === programme) : undefined;
  return row === undefined ? null : programmeName(null, row.name);
}

function option(value: string, text: string): HTMLElement {
  return h("option", { value }, [text]);
}

function generateSection(env: PageEnv, t: I18n, f: Frame, programme: string, view: FunderProfileView | null, calls: readonly CallChoice[], reload: () => Promise<void>): HTMLElement {
  const heading = t.label("ops.reports.generate.heading");
  const kinds = generatorKinds(view, calls);
  if (kinds.length === 0) {
    return section({ id: "ops-generate", title: heading, body: [
      emptyState({ icon: "file-text", title: t.label("ops.reports.generate.none_title"), text: t.label("ops.reports.generate.none"), attrs: { id: "ops-gen-none" } }),
    ] });
  }
  const kind = selectField({ id: "ops-gen-kind", name: "kind", label: t.label("ops.reports.generate.kind"), options: kinds.map((k) => option(k, t.label(`ops.reports.kind.${k}`))) });
  const call = selectField({ id: "ops-gen-call", name: "call", label: t.label("ops.reports.generate.call"), options: calls.map((c) => option(c.call, c.title)) });
  const period = selectField({
    id: "ops-gen-period",
    name: "period",
    label: t.label("ops.reports.generate.period"),
    options: (view?.periods ?? []).map((r) => option(r.period, periodWords(t, r))),
  });
  const sync = (): void => {
    const periodic = kind.control.value === PERIODIC;
    call.root.hidden = periodic;
    period.root.hidden = !periodic;
  };
  kind.control.addEventListener("change", sync);
  sync();
  const submit = button({ kind: "submit", id: "ops-gen-submit", label: t.label("ops.reports.generate.submit"), variant: "primary" });
  const form = formEl("ops-gen-form", [kind.root, call.root, period.root, buttonGroup({ buttons: [submit] })]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = generateBody(kind.control.value, call.control.value, period.control.value);
    if (body === null) {
      f.alert(t.label("ops.reports.generate.err"));
      return;
    }
    const r = await act(env, "report.generate", { programme }, body, (v) => decodeDrawn(v, "report"));
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("ops.reports.generate.done"));
  }, f.failed);
  return section({ id: "ops-generate", title: heading, body: [
    h("p", {}, [t.label("ops.reports.generate.intro")]),
    form,
    h("p", { class: "text-sm", id: "ops-reports-failure" }, [t.label("ops.reports.failure.body")]),
  ] });
}

/** What a report covers, in words: its call's title, or the whole programme. */
function coverWords(t: I18n, x: ReportRow, titles: ReadonlyMap<string, string>): string {
  if (x.call === null) return t.label("ops.reports.scope_programme");
  const title = titles.get(x.call);
  return title === undefined ? t.label("ops.reports.scope_call") : t.label("ops.reports.scope_call_named", { title });
}

function reportsSection(env: PageEnv, t: I18n, f: Frame, rows: readonly ReportRow[], titles: ReadonlyMap<string, string>, approver: boolean, render: () => Promise<void>): HTMLElement {
  const heading = t.label("ops.reports.made");
  if (rows.length === 0) {
    return section({ id: "ops-reports-made", title: heading, body: [
      emptyState({ icon: "file-text", title: t.label("ops.reports.none_title"), text: t.label("ops.reports.none"), attrs: { id: "ops-reports-none" } }),
    ] });
  }
  return section({ id: "ops-reports-made", title: heading, body: [
    factRows({
      id: "ops-reports-table",
      label: heading,
      rows: rows.map((x) => {
        const actions: HTMLElement[] = [];
        if (approver && !x.approved && !x.generatedByMe) {
          actions.push(button({
            kind: "action",
            id: `ops-report-approve-${x.report}`,
            variant: "secondary",
            size: "small",
            label: t.label("ops.reports.approve"),
            onPress: async () => {
              f.clearAlert();
              const a = await act(env, "report.approve", { report: x.report }, {}, anyObject);
              if (!a.ok) {
                f.problem(a.problem);
                return;
              }
              await render();
              f.status(t.label("ops.reports.approve_done"));
            },
            onFailure: f.failed,
          }));
        }
        const detail = !x.approved && x.generatedByMe ? [t.label(approver ? "ops.reports.mine" : "ops.reports.mine_waits")] : [];
        return {
          data: { "data-report": x.report, "data-kind": x.kind, "data-approved": String(x.approved), "data-document": x.document },
          label: t.label(`ops.reports.kind.${x.kind}`),
          badge: { tone: x.approved ? "success" : "neutral", text: x.approved ? t.label("ops.reports.approved") : t.label("ops.reports.draft"), data: { "data-state": x.approved ? "approved" : "draft" } },
          value: [coverWords(t, x, titles)],
          detail,
          actions,
        };
      }),
    }),
  ] });
}

async function mountReports(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const programme = params["programme"] ?? "";
  const named = await rolesOrNull();
  const f = frame(env, t, t.label("ops.reports.title", { name: named?.names.get(programme) ?? t.label("ops.programme.this") }));
  const render = async (): Promise<void> => {
    const r = await readOp(env, "report.list", { programme }, (v): v is readonly ReportRow[] => decodeReports(v) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([]);
      return;
    }
    const rows = decodeReports(r.data) ?? [];
    const roles = await rolesOrNull();
    const calls = callChoices(roles, programme);
    const titles = await reportCallTitles(env, rows, calls);
    const approver = can(roles, "financial_signatory");
    if (roles?.names.get(programme) === undefined) {
      const name = await reportProgrammeName(env, roles, programme);
      if (name !== null) f.retitle(t.label("ops.reports.title", { name }));
    }
    const panel = await profilePanel(env, t, programme, t.label("ops.reports.expected"));
    const body: Child[] = [
      h("p", {}, [t.label("ops.reports.intro")]),
      reportsSection(env, t, f, rows, titles, approver, render),
    ];
    if (can(roles, "programme_manager")) {
      body.push(generateSection(env, t, f, programme, panel.view, calls, render));
    }
    // M9 finish (R-RP-01): what the pinned funder profile asks for, and when.
    body.push(panel.root);
    f.show(body);
  };
  await guarded(f, render);
}

/**
 * The funder profile of a programme, read-only (R-RP-01; Daniel,
 * 2026-11-15 late): every Drafting, Judging and Operations role of the
 * programme opens it. The page holds the profile panel and nothing that
 * changes it.
 */
async function mountProfile(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const programme = params["programme"] ?? "";
  const named = await rolesOrNull();
  const f = frame(env, t, t.label("ops.profile.title", { name: named?.names.get(programme) ?? t.label("ops.programme.this") }));
  await guarded(f, async () => {
    const panel = await profilePanel(env, t, programme, t.label("ops.reports.expected"));
    f.show([h("p", { id: "ops-profile-read-only" }, [t.label("ops.profile.read_only")]), panel.root]);
  });
}

/** The operations pages, each with its route below `/app/`. */
export const OPERATIONS_PAGES: readonly JudgingPage[] = [
  { route: idRoute("ops.home", "/app/operations", []), mount: (env) => mountOperations(env) },
  { route: idRoute("ops.reports", "/app/programmes/{programme}/reports", ["programme"]), mount: (env, p) => mountReports(env, p) },
  { route: idRoute("ops.profile", "/app/programmes/{programme}/funder-profile", ["programme"]), mount: (env, p) => mountProfile(env, p) },
];
