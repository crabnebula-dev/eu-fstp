// The people admin page, `/app/programmes/{p}/people` (J1, J2, SoD-09,
// D1, R-LG-03; M4 design section 2.2).
//
// A tenant admin grants each role here, one by one. The grant is offered
// only for an invitee who accepted the confidentiality terms and
// verified identity, and while the programme is a draft only for a
// programme manager (`grantOffered`). Granting a role is high-risk, so
// the server asks for a step-up for each grant.
//
// A tenant admin's grant of a role to their own account needs a second
// admin's approval first (SoD-07). That admin approves it in the approval
// inbox (`admin.approve_self_grant`). The grant then names the approval
// the invitation row carries (`grantBody`), and the server consumes it.
// Without one, the server refuses the grant and names SoD-07.
//
// "Current roles" lists the programme's staff bindings by account id
// (`roles.list`, tenant admins only). An active role can be ended
// (`roles.end`) and a suspended one reinstated with a reason
// (`roles.reinstate`). Both are high-risk, so each asks for a step-up.
// For anyone else the section stays hidden, and the page never asks the
// read, so it causes no refusal (SA-09: a page shows only what the viewer
// may see). The page reads the caller's own `me.roles` first.
//
// Both lists are data tables. A suspended row has two actions, so they
// open its row menu. Its "Reinstate" opens a reason form under the
// table, since a reason field does not fit a menu item.

import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { frame, hush, ready, warn } from "../../creator/frame.js";
import { anyObject, call, report } from "../../creator/ops.js";
import { loadDraft } from "../../creator/pages/common.js";
import { loadInvitations } from "../invite.js";
import {
  bindingActions,
  grantBody,
  grantOffered,
  readBindings,
  reinstateBody,
  teamNames,
  type BindingRow,
  type InvitationRow,
} from "../model.js";
import { roleLabel, t } from "../i18n.js";
import { ruleHelp } from "../../ui/help.js";
import { readMyRoles } from "../../home/model.js";
import { badge } from "../../ui/feedback.js";
import { button } from "../../ui/button.js";
import { formEl, inlineField, onSubmit, textField } from "../../ui/form.js";
import { type DataRowActions, dataTable } from "../../ui/list.js";
import type { MenuAction } from "../../ui/menu.js";
import type { Tone } from "../../ui/types.js";

/** Mounts the people admin page of programme `p`. */
export function mount(p: string): void {
  const { main, alert } = frame({ title: t.label("people.admin.title"), alertId: "people-error" });
  const list = h("div", {});
  let programme: "draft" | "active" = "draft";
  const failed = (): void => warn(alert, t.label("people.action_failed"));

  const focusRow = (holder: HTMLElement, selector: string): void => {
    const again = holder.querySelector(selector);
    if (again instanceof HTMLElement) {
      again.setAttribute("tabindex", "-1");
      again.focus();
    }
  };

  // The grant is the one action of an invitation row, offered only when
  // `grantOffered` allows it.
  const grants: DataRowActions<InvitationRow> = {
    header: t.label("people.col.actions"),
    menuLabel: t.label("people.col.actions"),
    menuName: (row) => t.label("people.menu.name", { who: row.email }),
    of: (row) =>
      grantOffered(programme, row.role, row.state)
        ? [
            {
              data: { "data-action": "grant" },
              label: t.label("people.admin.grant"),
              onPress: async () => {
                hush(alert);
                const o = await call("roles.grant", [p], grantBody(row), anyObject);
                if (report(alert, o)) return;
                await loadInvitations(p, alert, list, grants);
                await loadBindings();
                focusRow(list, `tr[data-invitation="${row.id}"]`);
              },
            },
          ]
        : [],
    onFailure: failed,
  };

  main.append(
    h("p", {}, [t.label("people.admin.intro")]),
    // SA-11: the team page lists every role of the programme with names.
    h("p", {}, [h("a", { href: `/app/programmes/${p}/team`, "data-work": "team" }, [t.label("people.admin.team_link")])]),
    list,
  );

  const bindings = h("div", {});
  const section = h("section", { id: "bindings-section", "aria-labelledby": "bindings-title", hidden: true }, [
    h("h2", { id: "bindings-title" }, [t.label("people.bindings.title")]),
    h("p", {}, [t.label("people.bindings.intro")]),
    bindings,
  ]);
  main.append(section);

  let names: ReadonlyMap<string, string> = new Map();
  const personOf = (row: BindingRow): string => names.get(row.account) ?? t.label("people.bindings.unnamed");

  const stateOf = (row: BindingRow): [Tone, Label] =>
    row.state === "active"
      ? ["success", t.label("people.bindings.active")]
      : row.state === "suspended"
        ? ["warning", row.rule === null ? t.label("people.bindings.suspended") : t.label("people.bindings.suspended_rule")]
        : ["neutral", row.rule === null ? t.label("people.bindings.voided") : t.label("people.bindings.voided_rule")];

  /**
   * The reason form of a reinstatement, hidden under the table until the
   * row's "Reinstate" action opens it: a reason does not fit a row menu.
   */
  const reinstateForm = (row: BindingRow): { readonly form: HTMLFormElement; readonly reason: HTMLInputElement } => {
    const role = roleLabel(row.role);
    const reason = textField({ id: `reason-${row.binding}`, label: t.label("people.bindings.reason", { person: personOf(row) }), autocomplete: "off" });
    const submit = button({ kind: "submit", id: `reinstate-${row.binding}-confirm`, label: t.label("people.bindings.reinstate"), variant: "primary" });
    const titleId = `reinstate-${row.binding}-title`;
    const form = formEl(`reinstate-form-${row.binding}`, [
      h("h3", { id: titleId }, [t.label("people.bindings.reinstate_title", { role, person: personOf(row) })]),
      inlineField(reason, submit),
    ]);
    form.setAttribute("aria-labelledby", titleId);
    form.hidden = true;
    onSubmit(form, submit, async () => {
      hush(alert);
      const body = reinstateBody(reason.control.value);
      if (body === null) {
        warn(alert, t.label("people.bindings.reason_missing"));
        reason.control.focus();
        return;
      }
      const o = await call("roles.reinstate", [p, row.binding], body, anyObject);
      if (report(alert, o)) return;
      await loadBindings();
      focusRow(bindings, `tr[data-binding="${row.binding}"]`);
    }, failed);
    return { form, reason: reason.control };
  };

  const bindingTable = (rows: readonly BindingRow[]): HTMLElement[] => {
    const forms: HTMLElement[] = [];
    const actionsOf = (row: BindingRow): MenuAction[] =>
      bindingActions(row).map((action): MenuAction => {
        if (action === "end") {
          return {
            data: { "data-action": "end" },
            label: t.label("people.bindings.end"),
            danger: true,
            onPress: async () => {
              hush(alert);
              const o = await call("roles.end", [p, row.binding], {}, anyObject);
              if (report(alert, o)) return;
              await loadBindings();
              focusRow(bindings, `tr[data-binding="${row.binding}"]`);
            },
          };
        }
        const { form, reason } = reinstateForm(row);
        forms.push(form);
        return {
          data: { "data-action": "reinstate" },
          label: t.label("people.bindings.reinstate"),
          onPress: () => {
            form.hidden = false;
            reason.focus();
          },
        };
      });
    const table = dataTable<BindingRow>({
      id: "bindings",
      caption: t.label("people.bindings.caption"),
      primary: {
        header: t.label("people.col.role"),
        cell: (row) => ({ title: roleLabel(row.role), detail: personOf(row) }),
      },
      columns: [
        {
          header: t.label("people.col.status"),
          kind: "badges",
          cell: (row) => {
            const [tone, text] = stateOf(row);
            // The rule stays one click away, for support (SPEC 12: refusals name the rule).
            return [badge({ tone, text }), ...(row.state === "active" ? [] : ruleHelp(row.rule))];
          },
        },
      ],
      rows,
      rowHooks: (row) => ({ data: { "data-binding": row.binding, "data-account": row.account, "data-state": row.state } }),
      actions: {
        header: t.label("people.col.actions"),
        menuLabel: t.label("people.col.actions"),
        menuName: (row) => t.label("people.menu.name", { who: personOf(row) }),
        of: actionsOf,
        onFailure: failed,
      },
      missing: t.label("people.missing"),
      empty: { icon: "users", title: t.label("people.bindings.none_title"), text: t.label("people.bindings.none") },
    });
    return [table, ...forms];
  };

  // Only a tenant admin reads the bindings, so only a tenant admin asks.
  // A refusal still keeps the section hidden and shows no alert, so a
  // programme manager sees the page as before.
  async function loadBindings(): Promise<void> {
    const me = await call("me.roles", [], undefined, (v) => readMyRoles(v) !== null);
    if (me.kind !== "done" || readMyRoles(me.body)?.tenantAdmin !== true) return;
    const o = await call("roles.list", [p], undefined, (v) => readBindings(v) !== null);
    if (o.kind !== "done") return;
    const team = await call("team.list", [p], undefined, (v) => typeof v === "object" && v !== null);
    names = team.kind === "done" ? teamNames(team.body) : new Map();
    bindings.replaceChildren(...bindingTable(readBindings(o.body) ?? []));
    section.hidden = false;
  }

  void (async () => {
    const d = await loadDraft(p, alert);
    if (d === null) return;
    programme = d.status;
    const loaded = await loadInvitations(p, alert, list, grants);
    await loadBindings();
    if (loaded !== null) ready(main);
  })();
}
