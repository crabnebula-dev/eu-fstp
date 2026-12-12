// The team of a proposal (`proposal.add_member`, `proposal.add_guardian`,
// `proposal.team_invitations`, `proposal.withdraw_team_invitation`;
// journey J4, I-18, R-NG-01, state-machine NOTE 14, F-079, ADR-038).
//
// The lead invites team members while the draft is written, and invites
// the guardian whose consent a minor-flagged proposal needs before
// NEGOTIATION and before GRANTED. Only the lead invites (registry LEAD;
// `ActorRule::Lead`), so the page shows no form to anyone else.
//
// The page asks only for what an invitation needs: the invitee's email
// address. It asks for no identity attribute, such as a name, a birth
// date or a document. Nobody joins until they sign in with that address
// and accept the invitation on `/app/team-invitations` (Daniel,
// 2026-11-23). The invitation's answer is the same whatever the address
// names, and the list reads only `open`, `joined` or `not_joined`, so the
// page learns nothing else about the people it invites (TH-08, R-AN-01).

import { h } from "../core/dom.js";
import { type ApplicantOp, call } from "./client.js";
import { isEmail } from "./email.js";
import { type LeadInvitation, decodeLeadInvitations } from "./invitations.js";
import { loadProposal } from "./load.js";
import { guardianAddOffered, leadActionsOffered, teamEditable } from "./rules.js";
import { APP, type Frame, frame, instantTime, run, showFailure, t } from "./ui.js";
import { decodeAccepted } from "./wire.js";
import { button } from "../ui/button.js";
import { inlineField, showFieldError, textField } from "../ui/form.js";
import { badge, setStatus, statusRegion } from "../ui/feedback.js";
import { dataTable } from "../ui/list.js";
import type { Tone } from "../ui/types.js";
import { section } from "../ui/layout.js";

/** One invitation form: its operation and the ids and texts it uses. */
interface Invite {
  readonly op: Extract<ApplicantOp, "proposal.add_member" | "proposal.add_guardian">;
  /** The id prefix of its elements. */
  readonly prefix: string;
  /** The message key prefix of its texts. */
  readonly keys: string;
}

const MEMBER: Invite = { op: "proposal.add_member", prefix: "team-member", keys: "team.member" };
const GUARDIAN: Invite = { op: "proposal.add_guardian", prefix: "team-guardian", keys: "team.guardian" };

function inviteForm(f: Frame, id: string, invite: Invite, reload: () => void): HTMLElement {
  const heading = `${invite.prefix}-heading`;
  const email = textField({ id: `${invite.prefix}-email`, label: t(`${invite.keys}.email`), type: "email",
    autocomplete: "off",
    maxLength: 254 });
  const send = button({ kind: "submit", id: `${invite.prefix}-send`, label: t(`${invite.keys}.send`), variant: invite === GUARDIAN ? "secondary" : "primary" });
  const status = statusRegion({ id: `${invite.prefix}-status` });
  const form = h("form", { novalidate: true, "aria-labelledby": heading }, [inlineField(email, send)]);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    f.alerts.clear();
    const to = email.control.value.trim();
    if (!isEmail(to)) {
      showFieldError(email.control, email.error, t("team.email_invalid"));
      email.control.focus();
      return;
    }
    showFieldError(email.control, email.error, null);
    send.disabled = true;
    setStatus(status, "saving", "");
    run(f, async () => {
      const r = await call(invite.op, { proposal: id }, { email: to }, decodeAccepted);
      send.disabled = false;
      if (!r.ok) {
        setStatus(status, "failed", "");
        showFailure(f, r.failure);
        return;
      }
      // The address is not kept in the form once the invitation is sent.
      email.control.value = "";
      setStatus(status, "saved", t(`${invite.keys}.sent`));
      reload();
    });
  });
  return section({ titleId: heading, title: t(`${invite.keys}.heading`), body: [h("p", {}, [t(`${invite.keys}.intro`)]), form, status] });
}

/** The browser's zone, for the expiry. */
function zone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
  } catch {
    return "UTC";
  }
}

/** The tone of an invitation's state badge. */
function stateTone(i: LeadInvitation): Tone {
  switch (i.state) {
    case "open":
      return "info";
    case "joined":
      return "success";
    case "not_joined":
      return "neutral";
  }
}

/** The lead's invitations as a data table, `#team-invitations`, with Withdraw while one is open. */
function invitationsTable(f: Frame, id: string, rows: readonly LeadInvitation[], reload: () => void): HTMLElement {
  return dataTable<LeadInvitation>({
    id: "team-invitations",
    caption: t("team.invitations.caption"),
    primary: { header: t("team.invitations.col.email"), cell: (i) => ({ title: i.email }) },
    columns: [
      { header: t("team.invitations.col.role"), cell: (i) => [t(`team.invitations.role.${i.role}`)] },
      {
        header: t("team.invitations.col.state"),
        kind: "badges",
        cell: (i) => [badge({ tone: stateTone(i), text: t(`team.invitations.state.${i.state}`), data: { "data-state": i.state } })],
      },
      { header: t("team.invitations.expires"), cell: (i) => (i.state === "open" ? [instantTime(i.expires, zone())] : []) },
    ],
    rows,
    rowHooks: (i) => ({ data: { "data-invitation": i.invitation, "data-state": i.state } }),
    actions: {
      header: t("team.invitations.col.actions"),
      menuLabel: t("team.invitations.col.actions"),
      menuName: (i) => t("team.invitations.menu_name", { email: i.email }),
      of: (i) =>
        i.state === "open"
          ? [
              {
                id: `team-invitation-${i.invitation}-withdraw`,
                label: t("team.invitations.withdraw"),
                danger: true,
                onPress: async () => {
                  f.alerts.clear();
                  const r = await call("proposal.withdraw_team_invitation", { proposal: id, invitation: i.invitation }, {}, decodeAccepted);
                  if (!r.ok) {
                    showFailure(f, r.failure);
                    return;
                  }
                  reload();
                },
              },
            ]
          : [],
      onFailure: () => f.alerts.show([t("error.invalid")]),
    },
    missing: t("team.invitations.missing"),
    empty: { icon: "users", title: t("team.invitations.none_title"), text: t("team.invitations.none") },
  });
}

/** The lead's invitations of proposal `id`, reloaded after each change. */
function invitationsSection(f: Frame, id: string): { readonly root: HTMLElement; readonly reload: () => void } {
  const holder = h("div", {}, []);
  const reload = (): void => {
    run(f, async () => {
      const r = await call("proposal.team_invitations", { proposal: id }, undefined, decodeLeadInvitations);
      if (!r.ok) {
        showFailure(f, r.failure);
        return;
      }
      holder.replaceChildren(invitationsTable(f, id, r.value, reload));
    });
  };
  const root = section({ titleId: "team-invitations-heading", title: t("team.invitations.heading"), body: [holder] });
  return { root, reload };
}

/** Mounts the team page of proposal `id`. */
export function mountTeam(id: string): void {
  const f = frame(t("team.title"));
  f.main.append(h("p", {}, [h("a", { href: APP.proposal(id) }, [t("proposal.back")])]));
  run(f, async () => {
    const p = await loadProposal(f, id);
    if (p === null) {
      return;
    }
    if (!leadActionsOffered(p.role)) {
      f.main.append(h("p", {}, [t("lead.only")]));
      return;
    }
    const invitations = invitationsSection(f, id);
    const members = teamEditable(p.state);
    const guardian = guardianAddOffered(p.state);
    if (!members && !guardian) {
      f.main.append(h("p", {}, [t("team.closed")]), invitations.root);
      invitations.reload();
      return;
    }
    f.main.append(h("p", {}, [t("team.intro")]));
    if (members) {
      f.main.append(inviteForm(f, id, MEMBER, invitations.reload));
    }
    if (guardian) {
      f.main.append(inviteForm(f, id, GUARDIAN, invitations.reload));
    }
    f.main.append(invitations.root);
    invitations.reload();
  });
}
