// The invitations of the creator's People step, step 9 (J1, SoD-01 to
// SoD-13, D3; M4 design sections 2.2 and 3.2).
//
// `#invite-form` invites one person to one role (`creator.invite`).
// `#invitations` is a data table of every invitation of the programme
// with its state and the live separation of duties check: `pass`,
// `fail`, or `unchecked` while the invitee has no account yet. A failed
// check names the rule only, never an account (R-CF-03). The grant
// itself happens on the people admin page, with its own step-up, as the
// row action of this table.

import { ruleHelp } from "../ui/help.js";
import { h } from "../core/dom.js";
import type { Label } from "../core/i18n.js";
import { labelWithHelp } from "../help/help.js";
import { hush, warn } from "../creator/frame.js";
import { anyObject, call, report } from "../creator/ops.js";
import { ROLES, plausibleEmail, readInvitations, type InvitationRow } from "./model.js";
import { roleLabel, t } from "./i18n.js";
import { badge } from "../ui/feedback.js";
import { type DataRowActions, dataTable } from "../ui/list.js";
import { section } from "../ui/layout.js";
import type { Tone } from "../ui/types.js";

function stateBadge(row: InvitationRow): HTMLElement {
  const [tone, text]: [Tone, Label] =
    row.state === "invited"
      ? ["info", t.label("people.state.invited")]
      : row.state === "accepted"
        ? ["info", t.label("people.state.accepted")]
        : row.state === "verified"
          ? ["success", t.label("people.state.verified")]
          : ["success", t.label("people.state.granted")];
  return badge({ tone, text });
}

function sodBadge(row: InvitationRow): HTMLElement {
  const [tone, text]: [Tone, Label] =
    row.sod === "pass"
      ? ["success", t.label("people.sod.pass")]
      : row.sod === "fail"
        ? ["error", row.rule === null ? t.label("people.sod.fail") : t.label("people.sod.fail_rule")]
        : ["neutral", t.label("people.sod.unchecked")];
  return badge({ tone, text });
}

/**
 * The invitations as a data table, `#invitations`: the email, the role,
 * and the state and SoD check as badges. Each row carries them as
 * attributes too. `actions` adds the row actions of the people admin page.
 */
export function invitationsTable(rows: readonly InvitationRow[], actions?: DataRowActions<InvitationRow>): HTMLElement {
  return dataTable<InvitationRow>({
    id: "invitations",
    caption: t.label("people.invitations.title"),
    primary: { header: t.label("people.col.email"), cell: (row) => ({ title: row.email }) },
    columns: [
      { header: t.label("people.col.role"), cell: (row) => [roleLabel(row.role)] },
      {
        header: t.label("people.col.status"),
        kind: "badges",
        cell: (row) => [stateBadge(row), sodBadge(row), ...(row.sod === "fail" ? ruleHelp(row.rule) : [])],
      },
    ],
    rows,
    rowHooks: (row) => ({ data: { "data-invitation": row.id, "data-email": row.email, "data-sod": row.sod, "data-state": row.state } }),
    ...(actions === undefined ? {} : { actions }),
    missing: t.label("people.missing"),
    empty: { icon: "users", title: t.label("people.invitations.none_title"), text: t.label("people.invitations.none") },
  });
}

/** Reads the invitations of `p` into `holder`. Null when the read failed, shown in `alert`. */
export async function loadInvitations(
  p: string,
  alert: HTMLElement,
  holder: HTMLElement,
  actions?: DataRowActions<InvitationRow>,
): Promise<InvitationRow[] | null> {
  const o = await call("creator.invitations", [p], undefined, (v) => readInvitations(v) !== null);
  if (report(alert, o) || o.kind !== "done") return null;
  const rows = readInvitations(o.body) ?? [];
  holder.replaceChildren(invitationsTable(rows, actions));
  return rows;
}

/** The invitation form and list of programme `p`. Refusals show in `alert`. */
export function inviteSection(p: string, alert: HTMLElement): HTMLElement {
  const list = h("div", {});
  const email = h("input", { id: "invite-email", type: "email", autocomplete: "off", spellcheck: "false", required: true });
  const role = h("select", { id: "invite-role" }, ROLES.map((r) => h("option", { value: r }, [roleLabel(r)])));
  const organisation = h("input", { id: "invite-organisation", type: "text", inputmode: "numeric", autocomplete: "off" });
  const submit = h("button", { id: "invite-submit", type: "submit" }, [t.label("people.invite.submit")]);
  const status = h("p", { id: "invite-status", role: "status", class: "fstp-status" });
  const form = h("form", { id: "invite-form", novalidate: true }, [
    h("div", { class: "fstp-control" }, [...labelWithHelp("invite-email", t.label("people.invite.email"), "help.invite.email"), email]),
    h("div", { class: "fstp-control" }, [...labelWithHelp("invite-role", t.label("people.invite.role"), "help.invite.role"), role]),
    h("div", { class: "fstp-control" }, [
      ...labelWithHelp("invite-organisation", t.label("people.invite.organisation"), "help.invite.organisation"),
      organisation,
      h("p", { class: "fstp-hint", id: "invite-organisation-hint" }, [t.label("people.invite.organisation_hint")]),
    ]),
    submit,
  ]);
  organisation.setAttribute("aria-describedby", "invite-organisation-hint");
  let sending = false;
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (sending) return;
    const address = email instanceof HTMLInputElement ? email.value.trim() : "";
    const chosen = role instanceof HTMLSelectElement ? role.value : "";
    const org = organisation instanceof HTMLInputElement ? organisation.value.trim() : "";
    hush(alert);
    if (!plausibleEmail(address)) {
      warn(alert, t.label("people.invite.email_invalid"));
      email.setAttribute("aria-invalid", "true");
      email.focus();
      return;
    }
    if (org !== "" && !/^[0-9]{1,39}$/.test(org)) {
      warn(alert, t.label("people.invite.organisation_invalid"));
      organisation.focus();
      return;
    }
    email.removeAttribute("aria-invalid");
    sending = true;
    submit.setAttribute("aria-busy", "true");
    const body: Record<string, string> = { email: address, role: chosen };
    if (org !== "") body["organisation"] = org;
    void (async () => {
      try {
        const o = await call("creator.invite", [p], body, anyObject);
        if (report(alert, o)) return;
        status.textContent = t.label("people.invite.sent", { email: address });
        if (email instanceof HTMLInputElement) email.value = "";
        await loadInvitations(p, alert, list);
      } finally {
        sending = false;
        submit.removeAttribute("aria-busy");
      }
    })();
  });
  void loadInvitations(p, alert, list);
  return section({
    id: "people-invitations",
    titleId: "invite-title",
    title: t.label("people.invite.title"),
    body: [
      h("p", {}, [t.label("people.invite.intro")]),
      form,
      status,
      list,
    ],
  });
}
