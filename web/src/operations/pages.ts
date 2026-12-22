// The operations pages (lane L-UI2; M5 design sections 5 and 6;
// `docs/design/10-post-grant-screens.md` "Mentor and operations homes"
// and "Funder reporting and audit"): the queues of the Operations roles
// and the funder reports of a programme.
//
// - The payment queue is the caller's own `payment.queue`: line review,
//   the coordinator's milestone acceptance, approval, release and
//   confirmation, each only for the role that holds it (SoD-04, SoD-12,
//   SoD-20). The coordinator's request page is read only, so a milestone
//   acceptance is made from its queue item (R-PR-14).
// - R-RP-03: a report stays a draft until a Financial signatory who did
//   not generate it approves it. The page shows the rule from the cell.
// - I-44: a generation that does not reconcile fails. The page shows the
//   rule and the way on.
// - R-RP-04: the platform submits nothing to the funder portal.

import { h, type Child } from "../core/dom.js";
import type { I18n, Label } from "../core/i18n.js";
import { frame, guarded, idRoute, readOp, selectEl, type JudgingPage } from "../reviewer/kit.js";
import { profilePanel } from "./profile.js";
import {
  GRANT_PATHS,
  act,
  actionButton,
  anyObject,
  badge,
  buttonEl,
  can,
  formEl,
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
import { lineAmounts, requestLabel, statusBadge } from "../payments/pages.js";
import { contractStateBadge } from "../contract/pages.js";
import { isStateTag } from "../reviewer/kit.js";

const TASKS = ["review", "accept", "approve", "release", "confirm"] as const;

/**
 * One queued milestone acceptance (R-PR-14). The item links to the request and its evidence,
 * which the FSTP coordinator reads, and carries the action: the coordinator accepts the
 * milestones against the contract's acceptance criteria.
 */
function acceptItem(env: PageEnv, t: I18n, f: Frame, r: QueueRow, left: () => void): HTMLElement {
  const request = r.request.request;
  const page = link(GRANT_PATHS.payment(r.request.proposal, request), requestLabel(t, r.request, null));
  page.setAttribute("aria-describedby", referenceId(request));
  const li = h("li", { "data-request": request }, [page, ...rowFacts(t, r)]);
  const b = actionButton(`ops-accept-${request}`, t.label("ops.accept.submit"), f, async () => {
    f.clearAlert();
    const a = await act(env, "payment.accept_milestones", { request }, {}, anyObject);
    if (!a.ok) {
      // I-03: a conflict found while the page was open. The person reads why, not a rule number.
      if (a.problem.kind === "refused" && a.problem.rule === "I-03") {
        f.alert(t.label("ops.accept.conflict"));
      } else {
        f.problem(a.problem);
      }
      return;
    }
    const done = { request, proposal: r.request.proposal };
    li.replaceChildren(t.label("ops.accept.done", done));
    f.status(t.label("ops.accept.done", done));
    left();
  });
  b.className = "fstp-primary";
  b.setAttribute("aria-describedby", referenceId(request));
  li.append(" ", b);
  return li;
}

/** The id of the reference line of queued request `request`. */
function referenceId(request: string): string {
  return `ops-reference-${request}`;
}

/**
 * What tells one queued request from another on the same milestone: its proposal, its state, its
 * reference and the amount of each line.
 */
function rowFacts(t: I18n, r: QueueRow): Child[] {
  return [
    " ",
    t.label("ops.queue.of_proposal", { proposal: r.request.proposal }),
    " ",
    statusBadge(t, r.request.status),
    h("div", { class: "text-sm", id: referenceId(r.request.request) }, [t.label("pay.request.ref", { id: r.request.request })]),
    ...lineAmounts(t, r.request).map((x) => h("div", { class: "text-sm" }, [x])),
  ];
}

function queueSection(env: PageEnv, t: I18n, f: Frame, rows: readonly QueueRow[]): HTMLElement {
  const none = (): HTMLElement => h("p", { id: "ops-queue-none" }, [t.label("ops.queue.none")]);
  if (rows.length === 0) {
    return section("ops-queue", t.label("ops.queue.heading"), [none()]);
  }
  const root = h("div", {}, []);
  // R-PR-14: a request leaves the queue when the coordinator accepts it on this page. Its group
  // counts down, and the empty state shows once nothing is left.
  let waiting = rows.length;
  for (const task of TASKS) {
    const mine = rows.filter((r) => r.task === task);
    if (mine.length === 0) {
      continue;
    }
    let n = mine.length;
    const count = h("span", { class: "text-sm" }, [t.label("ops.queue.count", { n: String(n) })]);
    const left = (): void => {
      n -= 1;
      waiting -= 1;
      count.replaceChildren(t.label("ops.queue.count", { n: String(n) }));
      if (waiting === 0) {
        root.replaceChildren(none());
      }
    };
    root.append(
      h("h3", {}, [t.label(`ops.queue.task.${task}`), " ", count]),
      ...(task === "accept" ? [h("p", { class: "text-sm" }, [t.label("ops.accept.intro")])] : []),
      h(
        "ul",
        { class: "fstp-list", "data-task": task },
        mine.map((r) =>
          task === "accept"
            ? acceptItem(env, t, f, r, left)
            : h("li", { "data-request": r.request.request }, [
                h("a", { href: GRANT_PATHS.payment(r.request.proposal, r.request.request) }, [requestLabel(t, r.request, null)]),
                ...rowFacts(t, r),
              ]),
        ),
      ),
    );
  }
  return section("ops-queue", t.label("ops.queue.heading"), [root]);
}


function openByNumber(env: PageEnv, t: I18n, f: Frame): HTMLFormElement {
  const input = textField("ops-reports-number", t.label("ops.reports.open_label"), { inputmode: "numeric" });
  const submit = buttonEl("ops-reports-open", "submit", t.label("ops.reports.open_submit"));
  const form = formEl("ops-reports-form", [input.root, submit]);
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const v = input.control.value.trim();
    if (v === "") {
      input.control.focus();
      return;
    }
    if (!isIdText(v)) {
      f.alert(t.label("ops.reports.open_err"));
      return;
    }
    env.navigate(GRANT_PATHS.reports(v));
  });
  return form;
}

async function mountOperations(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f = frame(env, t, t.label("ops.title"));
  await guarded(f, async () => {
    const roles = await rolesOrNull();
    const body: Child[] = [h("p", {}, [t.label("ops.intro")]), h("p", { class: "text-sm" }, [t.label("ops.sod")])];
    const q = await readOp(env, "payment.queue", {}, (v): v is readonly QueueRow[] => decodeQueue(v) !== null);
    if (q.ok) {
      body.push(queueSection(env, t, f, decodeQueue(q.data) ?? []));
    } else {
      f.problem(q.problem);
    }
    // M5 reads follow-up: the contract versions awaiting the caller's own signature. The cell
    // lists a version for the signatory only once the grantee side signed (P-30).
    const s = await readOp(env, "contract.awaiting_me", {}, (v): v is readonly ToSignRow[] => decodeToSign(v) !== null);
    const toSign = s.ok ? (decodeToSign(s.data) ?? []) : [];
    if (toSign.length > 0 || can(roles, "contract_signatory")) {
      const rows = toSign.map((r) =>
        h("li", { "data-contract": r.contract }, [link(GRANT_PATHS.contract(r.proposal), t.label("ops.contracts.open", { id: r.proposal })), " ", contractStateBadge(t, r.state)]),
      );
      body.push(
        section("ops-contracts", t.label("ops.contracts.heading"), [
          h("p", {}, [t.label("ops.contracts.intro")]),
          rows.length === 0 ? h("p", { id: "ops-contracts-none" }, [t.label("ops.contracts.none")]) : h("ul", { class: "fstp-list" }, rows),
        ]),
      );
    }
    // The grants the caller reads, each linked, so nobody types a proposal number.
    const g = await readOp(env, "grant.list_mine", {}, (v): v is readonly GrantRow[] => decodeGrantList(v) !== null);
    const grants = g.ok ? (decodeGrantList(g.data) ?? []) : [];
    if (grants.length > 0) {
      body.push(
        section("ops-grants", t.label("ops.grants.heading"), [
          h(
            "ul",
            { class: "fstp-list" },
            grants.map((r) => h("li", { "data-grant": r.proposal }, [link(GRANT_PATHS.grant(r.proposal), t.label("ops.grants.row", { id: r.proposal })), " ", badge(isStateTag(r.state) ? t.label(`kit.state.${r.state}`) : r.state, r.state)])),
          ),
        ]),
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
    const rp = await readOp(env, "report.programmes", {}, (v): v is readonly ReportProgramme[] => decodeReportProgrammes(v) !== null);
    const listed = rp.ok ? (decodeReportProgrammes(rp.data) ?? []).map((p) => p.id) : rp.problem.kind === "refused" ? [] : reporting;
    const programmes = [...new Set(listed)].sort((a, b) => (a.length === b.length ? (a < b ? -1 : 1) : a.length - b.length));
    // "Your programme" only where a binding names it; a tenant-wide role gets the plain label.
    const label = (p: string): Label => t.label(programmes.length === 1 && bound.has(p) ? "ops.reports.programme_only" : "ops.reports.programme", { id: p });
    const reportRole = roles === null || can(roles, "programme_manager") || can(roles, "auditor") || can(roles, "financial_signatory");
    if (programmes.length > 0 || reportRole) {
      body.push(
        section("ops-reports", t.label("ops.reports.heading"), [
          h("ul", { class: "fstp-list" }, programmes.map((p) => h("li", { "data-programme": p }, [link(GRANT_PATHS.reports(p), label(p))]))),
          h("details", { id: "ops-reports-details" }, [h("summary", {}, [t.label("ops.reports.open_by_number")]), openByNumber(env, t, f)]),
        ]),
      );
    }
    body.push(h("p", { class: "text-sm" }, [t.label("ops.roles_callout"), " ", link("/app/admin/onboarding/summary", t.label("ops.roles_link"))]));
    f.show(body);
  });
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

const KINDS = ["audit_file", "call_publication_record", "periodic_reporting_data", "deliverable_draft", "open_call_package"] as const;

function generateSection(env: PageEnv, t: I18n, f: Frame, programme: string, reload: () => Promise<void>): HTMLElement {
  const kind = selectEl(
    { id: "ops-gen-kind", name: "kind" },
    KINDS.map((k) => h("option", { value: k }, [t.label(`ops.reports.kind.${k}`)])),
  );
  const call = textField("ops-gen-call", t.label("ops.reports.generate.call"), { inputmode: "numeric" });
  // P-57 (Daniel, 2026-11-15 late): the periodic data names a reporting
  // period of P-57 by its number, as the profile panel lists them.
  const period = textField("ops-gen-period", t.label("ops.reports.generate.period"), { inputmode: "numeric" });
  const submit = buttonEl("ops-gen-submit", "submit", t.label("ops.reports.generate.submit"));
  const form = formEl("ops-gen-form", [
    h("div", { class: "fstp-field" }, [h("label", { for: "ops-gen-kind" }, [t.label("ops.reports.generate.kind")]), kind]),
    call.root,
    period.root,
    submit,
  ]);
  onSubmit(f, form, submit, async () => {
    f.clearAlert();
    const body: Record<string, unknown> = { kind: kind.value };
    if (kind.value === "periodic_reporting_data") {
      const p = period.control.value.trim();
      if (!/^[1-9][0-9]{0,4}$/.test(p)) {
        f.alert(t.label("ops.reports.generate.err"));
        return;
      }
      body["period"] = p;
    } else {
      const c = call.control.value.trim();
      if (!isIdText(c)) {
        f.alert(t.label("ops.reports.generate.err"));
        return;
      }
      body["call"] = c;
    }
    const r = await act(env, "report.generate", { programme }, body, (v) => decodeDrawn(v, "report"));
    if (!r.ok) {
      f.problem(r.problem);
      if (r.problem.kind === "refused" && r.problem.rule === "I-44") {
        f.show([]);
      }
      return;
    }
    await reload();
    f.status(t.label("ops.reports.generate.done"));
  });
  return section("ops-generate", t.label("ops.reports.generate.heading"), [form]);
}

async function mountReports(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const programme = params["programme"] ?? "";
  const f = frame(env, t, t.label("ops.reports.title", { id: programme }));
  const render = async (): Promise<void> => {
    const r = await readOp(env, "report.list", { programme }, (v): v is readonly ReportRow[] => decodeReports(v) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(GRANT_PATHS.operations, t.label("ops.reports.back"))])]);
      return;
    }
    const rows = decodeReports(r.data) ?? [];
    const roles = await rolesOrNull();
    const approver = can(roles, "financial_signatory");
    const body: Child[] = [
      h("p", {}, [link(GRANT_PATHS.operations, t.label("ops.reports.back"))]),
      h("p", { class: "text-sm" }, [t.label("ops.reports.no_submit")]),
    ];
    // M9 finish (R-RP-01): the funder profile the programme pins.
    body.push(await profilePanel(env, t, programme));
    if (rows.length === 0) {
      body.push(h("p", { id: "ops-reports-none" }, [t.label("ops.reports.none")]));
    } else {
      body.push(
        h("table", { id: "ops-reports-table" }, [
          h("caption", {}, [t.label("ops.reports.caption")]),
          h("thead", {}, [
            h("tr", {}, [
              h("th", { scope: "col" }, [t.label("ops.reports.col_kind")]),
              h("th", { scope: "col" }, [t.label("ops.reports.col_scope")]),
              h("th", { scope: "col" }, [t.label("ops.reports.col_hash")]),
              h("th", { scope: "col" }, [t.label("ops.reports.col_template")]),
              h("th", { scope: "col" }, [t.label("ops.reports.col_state")]),
            ]),
          ]),
          h(
            "tbody",
            {},
            rows.map((x) => {
              const approve =
                approver && !x.approved && !x.generatedByMe
                  ? actionButton(`ops-report-approve-${x.report}`, t.label("ops.reports.approve", { id: x.report }), f, async () => {
                      f.clearAlert();
                      const a = await act(env, "report.approve", { report: x.report }, {}, anyObject);
                      if (!a.ok) {
                        f.problem(a.problem);
                        return;
                      }
                      await render();
                      f.status(t.label("ops.reports.approve_done"));
                    })
                  : null;
              return h("tr", { "data-report": x.report, "data-approved": String(x.approved) }, [
                h("th", { scope: "row" }, [t.label(`ops.reports.kind.${x.kind}`)]),
                h("td", {}, [x.call !== null ? t.label("ops.reports.scope_call", { id: x.call }) : t.label("ops.reports.scope_programme", { id: x.programme ?? programme })]),
                h("td", {}, [h("code", {}, [x.document])]),
                h("td", {}, [x.template]),
                h("td", {}, [
                  badge(x.approved ? t.label("ops.reports.approved") : t.label("ops.reports.draft"), x.approved ? "approved" : "draft"),
                  ...(approve !== null ? [" ", approve] : []),
                  ...(approver && !x.approved && x.generatedByMe ? [h("span", { class: "text-sm" }, [" ", t.label("ops.reports.mine")])] : []),
                ]),
              ]);
            }),
          ),
        ]),
      );
    }
    if (can(roles, "programme_manager")) {
      body.push(generateSection(env, t, f, programme, render));
      body.push(
        h("p", { class: "text-sm", id: "ops-reports-failure" }, [
          t.label("ops.reports.failure.body"),
          " ",
          h("span", {}, [t.label("ops.reports.failure.support"), " ", h("span", { class: "text-sm" }, [t.label("ops.reports.failure.support_note")])]),
        ]),
      );
    }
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
  const f = frame(env, t, t.label("ops.profile.title", { id: programme }));
  await guarded(f, async () => {
    f.show([
      h("p", {}, [link("/app/", t.label("ops.profile.home"))]),
      h("p", { class: "text-sm", id: "ops-profile-read-only" }, [t.label("ops.profile.read_only")]),
      await profilePanel(env, t, programme),
    ]);
  });
}

/** The operations pages, each with its route below `/app/`. */
export const OPERATIONS_PAGES: readonly JudgingPage[] = [
  { route: idRoute("ops.home", "/app/operations", []), mount: (env) => mountOperations(env) },
  { route: idRoute("ops.reports", "/app/programmes/{programme}/reports", ["programme"]), mount: (env, p) => mountReports(env, p) },
  { route: idRoute("ops.profile", "/app/programmes/{programme}/funder-profile", ["programme"]), mount: (env, p) => mountProfile(env, p) },
];
