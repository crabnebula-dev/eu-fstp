// The approval inbox of tenant admins, `/app/admin/approvals` (R-PG-03,
// I-66, I-67, SoD-07; M4 design sections 2.2 J1 and J2, and 3.2).
//
// - An activation request shows as
//   `li[data-approval="activation"][data-programme]`. Approving it is
//   high-risk, so the server asks for a step-up. A builder of the draft
//   is never offered the approval (I-67), and the server refuses one
//   anyway, before any step-up.
// - A tenant admin's grant of a role to their own account shows as
//   `li[data-approval="self_grant"][data-id]`. A second admin approves it
//   with step-up (`admin.approve_self_grant`, SoD-07). The requesting
//   admin is never offered the approval, and the server refuses one
//   anyway. The grant on the people admin page then names the approval.
// - ADR-022 (Daniel, 2026-11-15): a tenant admin who built the draft is
//   offered "Approve as override" instead, with a reason field, on rows
//   the server marks `overridable`. The reason must not be blank. The
//   call `creator.override_activation` is high-risk, so the server asks
//   for a step-up, and it records the reason.
// - A refusal shows in `#approval-error` with the rule it names.
//
// The recovery and break-glass approvals of J10 belong to lane W4d, so
// this page lists activation and self-grant requests only.
//
// Interim, pending Daniel and lane W3a: the self-grant row and the empty
// body of `POST /admin/approvals/{a}` are this lane's reading. The
// server knows the grant an approval belongs to, so the page sends none.

import { type Child, h } from "../../core/dom.js";
import { readMyRoles } from "../../home/model.js";
import { roleLabel } from "../../people/i18n.js";
import { frame, hush, ready, warn } from "../frame.js";
import { t } from "../i18n.js";
import { readApprovals, readUnlisted, type ApprovalRow } from "../model.js";
import { anyObject, call, report, type Outcome } from "../ops.js";
import { PATHS, failed, link, loadDraft } from "./common.js";
import { button as kitButton } from "../../ui/button.js";
import { badge, emptyState, statusRegion } from "../../ui/feedback.js";
import { textArea } from "../../ui/form.js";
import { dataTable } from "../../ui/list.js";
import type { MenuAction } from "../../ui/menu.js";

/** The call the override form makes: `call` of `../ops.js` on the page. */
export type OverrideSend = (
  name: "creator.override_activation",
  params: readonly string[],
  body: { readonly revision: string; readonly reason: string },
) => Promise<Outcome>;

/** The largest reason, in UTF-8 bytes: the server's free-text limit. */
export const MAX_REASON_BYTES = 64 * 1024;

/**
 * The "Approve as override" form of one activation row (ADR-022). It
 * says in plain words what the override does, asks for a reason, and
 * sends `creator.override_activation` with the revision and the reason.
 * A blank reason is refused here, as the server refuses it. `done` runs
 * once the call completed.
 */
export function overrideForm(
  row: ApprovalRow,
  revisionOf: () => Promise<string | null>,
  alert: HTMLElement,
  send: OverrideSend,
  done: () => void,
): HTMLElement {
  const id = `override-reason-${row.programme}`;
  const reason = textArea({ id, name: "reason", label: t.label("creator.approvals.override_reason"), rows: 3, required: true });
  const state = statusRegion();
  const button = kitButton({
    kind: "action",
    data: { "data-action": "override" },
    label: t.label("creator.approvals.override"),
    variant: "primary",
    onFailure: failed(alert),
    onPress: async () => {
      hush(alert);
      const text = reason.control.value;
      if (text.trim() === "" || new TextEncoder().encode(text).length > MAX_REASON_BYTES) {
        warn(alert, t.label("creator.approvals.override_empty"));
        return;
      }
      const revision = await revisionOf();
      if (revision === null) return;
      const o = await send("creator.override_activation", [row.programme], { revision, reason: text });
      if (report(alert, o)) return;
      button.remove();
      form.setAttribute("data-status", "approved");
      state.textContent = t.label("creator.approvals.overridden");
      done();
    },
  });
  const form = h("div", { class: "fstp-override", "data-override": row.programme }, [
    h("p", {}, [t.label("creator.approvals.override_intro")]),
    reason.root,
    button,
    state,
  ]);
  return form;
}

/**
 * Fills `slot` with the override form of programme `p` when the reader
 * is a tenant admin who built it and its activation is requested
 * (ADR-022). The set-up wizard's Review and confirm page and its
 * progress page call it on their `i67-override` slot. Anyone else reads
 * nothing more, and the slot stays empty and hidden. `after` runs once
 * the override completed.
 */
export async function offerOverride(
  slot: HTMLElement,
  p: string,
  alert: HTMLElement,
  after: () => void,
): Promise<void> {
  const me = await call("me.roles", [], undefined, (v) => readMyRoles(v) !== null);
  if (me.kind !== "done" || readMyRoles(me.body)?.tenantAdmin !== true) return;
  const o = await call("admin.approvals", [], undefined, (v) => readApprovals(v) !== null);
  if (o.kind !== "done") return;
  const row = (readApprovals(o.body) ?? []).find((r) => r.kind === "activation" && r.programme === p && r.overridable);
  if (row === undefined) return;
  const revisionOf = async (): Promise<string | null> => {
    if (row.revision !== null) return row.revision;
    const d = await loadDraft(p, alert);
    return d === null ? null : d.revision;
  };
  slot.append(overrideForm(row, revisionOf, alert, (n, ps, b) => call(n, ps, b, anyObject), after));
  slot.removeAttribute("hidden");
}

/** One self-grant row of the inbox, with the members the list read checked. */
interface SelfGrantRow {
  readonly row: ApprovalRow;
  readonly approval: string;
  readonly role: string;
  readonly grantee: string;
}

/** Mounts the approval inbox. */
export function mount(): void {
  const { main, alert } = frame({ title: t.label("creator.approvals.title"), alertId: "approval-error" });
  const list = h("div", { id: "approvals" });
  const grants = h("div", { id: "self-grants" });

  // The status of a row: a "waiting" badge, and the region that says
  // the approval is done. The approve action fills it.
  const waiting = new Map<string, { readonly badge: HTMLElement; readonly state: HTMLElement }>();
  const statusOf = (key: string): Child[] => {
    const b = badge({ tone: "warning", text: t.label("creator.approvals.waiting") });
    const state = statusRegion();
    waiting.set(key, { badge: b, state });
    return [b, state];
  };
  /** Marks the row `selector` of `table` approved: no more action, and `message` in its status. */
  const approved = (table: HTMLElement | null, selector: string, key: string, message: string): void => {
    const tr = table?.querySelector(selector) ?? null;
    tr?.setAttribute("data-status", "approved");
    tr?.querySelector('[data-action="approve"]')?.remove();
    const w = waiting.get(key);
    w?.badge.remove();
    if (w !== undefined) w.state.textContent = message;
  };

  let activationTable: HTMLElement | null = null;
  const activationRow = (p: string): string => `tr[data-approval="activation"][data-programme="${p}"]`;
  const activationStatus = (row: ApprovalRow): Child[] => {
    if (row.approvable) return statusOf(`activation:${row.programme}`);
    const note: Child[] = [h("p", {}, [t.label("creator.approvals.builder")])];
    if (row.overridable) {
      // ADR-022: the override needs a reason, so its form stays in the row.
      const revisionOf = async (): Promise<string | null> => {
        if (row.revision !== null) return row.revision;
        const d = await loadDraft(row.programme, alert);
        return d === null ? null : d.revision;
      };
      note.push(
        overrideForm(row, revisionOf, alert, (n, p, b) => call(n, p, b, anyObject), () => {
          activationTable?.querySelector(activationRow(row.programme))?.setAttribute("data-status", "approved");
        }),
      );
    }
    return note;
  };
  const approveActivation = (row: ApprovalRow): MenuAction => {
    const name = row.name ?? row.programme;
    return {
      data: { "data-action": "approve" },
      label: t.label("creator.approvals.approve", { name }),
      onPress: async () => {
        hush(alert);
        let revision = row.revision;
        if (revision === null) {
          const d = await loadDraft(row.programme, alert);
          if (d === null) return;
          revision = d.revision;
        }
        const o = await call("creator.approve_activation", [row.programme], { revision }, anyObject);
        if (report(alert, o)) return;
        approved(activationTable, activationRow(row.programme), `activation:${row.programme}`, t.label("creator.approvals.approved"));
      },
    };
  };
  const activations = (rows: readonly ApprovalRow[]): HTMLElement => {
    activationTable = dataTable<ApprovalRow>({
      caption: t.label("creator.approvals.pending"),
      primary: { header: t.label("creator.approvals.col_programme"), cell: (r) => ({ title: r.name ?? r.programme }) },
      columns: [
        { header: t.label("creator.approvals.col_review"), cell: (r) => [link(PATHS.step(r.programme, "review"), t.label("creator.approvals.review", { name: r.name ?? r.programme }))] },
        { header: t.label("creator.approvals.col_status"), cell: activationStatus },
      ],
      rows,
      rowHooks: (r) => ({ data: { "data-approval": "activation", "data-programme": r.programme } }),
      actions: {
        header: t.label("creator.approvals.col_actions"),
        menuLabel: t.label("creator.approvals.actions"),
        menuName: (r) => t.label("creator.approvals.actions_for", { name: r.name ?? r.programme }),
        of: (r) => (r.approvable ? [approveActivation(r)] : []),
        onFailure: failed(alert),
      },
      missing: t.label("creator.approvals.missing"),
      empty: { icon: "badge-check", title: t.label("creator.approvals.none_title"), text: t.label("creator.approvals.none") },
    });
    return activationTable;
  };

  let grantTable: HTMLElement | null = null;
  const grantRow = (approval: string): string => `tr[data-approval="self_grant"][data-id="${approval}"]`;
  const approveGrant = (g: SelfGrantRow): MenuAction => ({
    data: { "data-action": "approve" },
    label: t.label("creator.approvals.approve_grant", { handle: g.grantee, role: roleLabel(g.role) }),
    onPress: async () => {
      hush(alert);
      const o = await call("admin.approve_self_grant", [g.approval], {}, anyObject);
      if (report(alert, o)) return;
      approved(grantTable, grantRow(g.approval), `self_grant:${g.approval}`, t.label("creator.approvals.grant_approved", { handle: g.grantee }));
    },
  });
  const selfGrants = (rows: readonly SelfGrantRow[]): HTMLElement => {
    grantTable = dataTable<SelfGrantRow>({
      caption: t.label("creator.approvals.self_grants"),
      primary: { header: t.label("creator.approvals.col_grantee"), cell: (g) => ({ title: g.grantee, detail: g.row.name ?? g.row.programme }) },
      columns: [
        { header: t.label("creator.approvals.col_role"), kind: "badges", cell: (g) => [badge({ tone: "neutral", text: roleLabel(g.role) })] },
        {
          header: t.label("creator.approvals.col_status"),
          cell: (g) => (g.row.approvable ? statusOf(`self_grant:${g.approval}`) : [h("p", {}, [t.label("creator.approvals.own_grant")])]),
        },
      ],
      rows,
      rowHooks: (g) => ({ data: { "data-approval": "self_grant", "data-id": g.approval, "data-programme": g.row.programme } }),
      actions: {
        header: t.label("creator.approvals.col_actions"),
        menuLabel: t.label("creator.approvals.actions"),
        menuName: (g) => t.label("creator.approvals.actions_for", { name: g.grantee }),
        of: (g) => (g.row.approvable ? [approveGrant(g)] : []),
        onFailure: failed(alert),
      },
      missing: t.label("creator.approvals.missing"),
      empty: { title: t.label("creator.approvals.no_self_grants_title"), text: t.label("creator.approvals.no_self_grants") },
    });
    return grantTable;
  };

  const filters = h("div", { class: "approval-filters", role: "group", "aria-label": t.label("creator.approvals.filter") });
  const card = h("section", { class: ["portal-card", "approval-card"].join(" ") }, [filters, list, grants]);
  main.append(h("p", {}, [t.label("creator.approvals.intro")]), card);

  void (async () => {
    const o = await call("admin.approvals", [], undefined, (v) => readApprovals(v) !== null);
    if (report(alert, o) || o.kind !== "done") return;
    const rows = readApprovals(o.body) ?? [];
    const pending = rows.filter((r) => r.kind === "activation");
    const own: SelfGrantRow[] = [];
    for (const r of rows) {
      if (r.kind === "self_grant" && r.approval !== null && r.role !== null && r.grantee !== null) {
        own.push({ row: r, approval: r.approval, role: r.role, grantee: r.grantee });
      }
    }
    // A kind the server names as unlisted is never shown as empty.
    const grantsUnlisted = readUnlisted(o.body).includes("self_grant");
    if (!grantsUnlisted && pending.length + own.length === 0) {
      filters.remove();
      list.replaceChildren(emptyState({ icon: "badge-check", title: t.label("creator.approvals.empty_title"), text: t.label("creator.approvals.empty") }));
      ready(main);
      return;
    }
    list.replaceChildren(activations(pending));
    grants.replaceChildren(
      grantsUnlisted
        ? h("p", { "data-unlisted": "self_grant" }, [t.label("creator.approvals.self_grants_unlisted")])
        : selfGrants(own),
    );
    if (grantsUnlisted) {
      filters.remove();
    } else {
      for (const [i, key] of ["all", "pending", "self_grants"].entries()) {
        // A filter is a pressed-or-not pill of `.approval-filters`, which no kit button draws.
        const filter = h("button", { type: "button", "aria-pressed": String(i === 0) }, [t.label(`creator.approvals.${key}`)]);
        filter.addEventListener("click", () => {
          for (const other of Array.from(filters.children)) other.setAttribute("aria-pressed", String(other === filter));
          list.hidden = i === 2;
          grants.hidden = i === 1;
        });
        filters.append(filter);
      }
    }
    ready(main);
  })();
}
