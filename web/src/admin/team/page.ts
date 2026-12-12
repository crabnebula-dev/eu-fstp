// The team page `/app/programmes/{programme}/team` and the member page
// `/app/admin/members` (SA-11, Daniel 2026-11-15 night;
// `docs/design/spec-amendments.md`).
//
// - The team page reads `team.list`: every Drafting, Judging and
//   Operations role of the programme, open invitations included. Its
//   readers are the programme's manager and the tenant admins, and the
//   page gate admits them by the same read (SA-09).
// - The member page reads `admin.members`: every member account of the
//   organisation with its roles across programmes. Tenant admins only.
// - Each row shows the display name and, under it, the invitation or
//   login email. A missing one shows a muted dash. The display name is
//   shown on these two pages only (I-17, P-11, I-27).
// - The pages offer the actions the reply's `actions` names, row by row
//   (`roleActions`): grant, end and reinstate, each high-risk, so the
//   cell asks for a step-up (`act`). One action is a small button in
//   the row; two or more open the row menu. Reinstating needs a reason,
//   so its action opens a small form under the table. The team page
//   also invites a person (`creator.invite`) while the programme has a
//   creator draft. The server decides every action again.
// - Applicants and their teams are never listed: the reply admits no
//   Receiving role (`TEAM_ROLES`).

import { h, type Child } from "../../core/dom.js";
import { ruleHelp } from "../../ui/help.js";
import { labelWithHelp } from "../../help/help.js";
import type { I18n, Label } from "../../core/i18n.js";
import { createRouter, type RouteDef } from "../../core/router.js";
import { act, anyObject, link } from "../../grant/kit.js";
import { ROLES, plausibleEmail } from "../../people/model.js";
import { frame, idRoute, pageI18n, readOp, type Frame, type JudgingPage, type PageEnv } from "../../reviewer/kit.js";
import { TEAM_LABELS } from "./messages.en.js";
import { get } from "../../auth/api.js";
import { VERIFICATION_PEOPLE, decodePeople, verifyAction, type PersonRow } from "./verify.js";
import { programmeNames } from "../../home/titles.js";
import { badge } from "../../ui/feedback.js";
import { dataTable } from "../../ui/list.js";
import type { MenuAction } from "../../ui/menu.js";
import type { Tone } from "../../ui/types.js";
import {
  TEAM_PATHS,
  dayOf,
  decodeMembers,
  decodeTeam,
  roleActions,
  type Member,
  type MembersReply,
  type RoleRow,
  type TeamAction,
  type TeamReply,
  type TeamRow,
} from "./model.js";
import { button } from "../../ui/button.js";
import { formEl, inlineField, inputEl, onSubmit, selectEl, textField } from "../../ui/form.js";
import { card } from "../../ui/layout.js";

function labels(env: PageEnv): I18n {
  return pageI18n(env, TEAM_LABELS);
}

function roleText(t: I18n, role: string): Label {
  return t.label(`team.role.${role}`);
}

function statusText(t: I18n, r: RoleRow): Label {
  return t.label(`team.status.${r.status}`);
}

/** The tone of a role's status badge. */
function statusTone(r: RoleRow): Tone {
  switch (r.status) {
    case "active":
      return "success";
    case "suspended":
      return "warning";
    case "ended":
      return "neutral";
    case "invited":
    case "accepted":
    case "verified":
      return "info";
  }
}

function datesText(t: I18n, r: RoleRow): Label {
  if (r.start === null) return t.label("team.dates.none");
  const start = dayOf(r.start);
  return r.end === null ? t.label("team.dates.from", { start }) : t.label("team.dates.from_until", { start, end: dayOf(r.end) });
}

/** A key that names one role of a page: its binding or its invitation. */
function keyOf(r: RoleRow): string {
  return r.binding !== null ? `binding-${r.binding}` : `invitation-${r.invitation ?? "none"}`;
}

/** How a row's menu and forms name the person: the display name, else the email, else "this person". */
function whoOf(t: I18n, name: string | null, email: string | null): string {
  return name ?? email ?? t.label("team.someone");
}

/** The words of one role action, as the team page or the member page says them. */
type ActionWords = (a: "grant" | "end" | "reinstate") => Label;

/**
 * The small form a reinstatement needs: its reason and a confirm button.
 * It stays hidden under the table until the row's "Reinstate" action
 * opens it, since a reason field does not fit in a row menu.
 */
function reinstateForm(
  env: PageEnv,
  t: I18n,
  f: Frame,
  p: string,
  binding: string,
  key: string,
  title: Label,
  reload: () => Promise<void>,
): { readonly form: HTMLFormElement; readonly reason: HTMLInputElement } {
  const reason = textField({ id: `reason-${key}`, label: t.label("team.action.reason"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: `reinstate-${key}-confirm`, label: t.label("team.action.reinstate"), variant: "primary" });
  const titleId = `reinstate-${key}-title`;
  const form = formEl(`reinstate-form-${key}`, [h("h2", { id: titleId }, [title]), inlineField(reason, submit)]);
  form.setAttribute("aria-labelledby", titleId);
  form.hidden = true;
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const why = reason.control.value.trim();
    if (why === "") {
      f.alert(t.label("team.action.reason_missing"));
      reason.control.focus();
      return;
    }
    const done = await act(env, "roles.reinstate", { programme: p, binding }, { reason: why }, anyObject);
    if (!done.ok) return f.problem(done.problem);
    await reload();
    f.status(t.label("team.action.reinstated"));
  }, f.failed);
  return { form, reason: reason.control };
}

/**
 * The row actions of one role. Each runs its operation through `act`,
 * which answers the cell's step-up, then reloads the page. A
 * reinstatement opens its reason form, which goes into `forms`.
 */
function roleMenu(
  env: PageEnv,
  t: I18n,
  f: Frame,
  r: RoleRow,
  actions: readonly TeamAction[],
  reload: () => Promise<void>,
  words: ActionWords,
  formTitle: Label,
  forms: HTMLElement[],
): MenuAction[] {
  const p = r.programme;
  if (p === null) return [];
  const out: MenuAction[] = [];
  const key = keyOf(r);
  for (const a of roleActions(r, actions)) {
    if (a === "grant" && r.invitation !== null) {
      const invitation = r.invitation;
      out.push({
        id: `grant-${key}`,
        data: { "data-action": "grant" },
        label: words("grant"),
        onPress: async () => {
          f.clearAlert();
          const done = await act(env, "roles.grant", { programme: p }, { invitation }, anyObject);
          if (!done.ok) return f.problem(done.problem);
          await reload();
          f.status(t.label("team.action.granted"));
        },
      });
    } else if (a === "end" && r.binding !== null) {
      const binding = r.binding;
      out.push({
        id: `end-${key}`,
        data: { "data-action": "end" },
        label: words("end"),
        danger: true,
        onPress: async () => {
          f.clearAlert();
          const done = await act(env, "roles.end", { programme: p, binding }, {}, anyObject);
          if (!done.ok) return f.problem(done.problem);
          await reload();
          f.status(t.label("team.action.ended"));
        },
      });
    } else if (a === "reinstate" && r.binding !== null) {
      const { form, reason } = reinstateForm(env, t, f, p, r.binding, key, formTitle, reload);
      forms.push(form);
      out.push({
        id: `reinstate-${key}`,
        data: { "data-action": "reinstate" },
        label: words("reinstate"),
        onPress: () => {
          form.hidden = false;
          reason.focus();
        },
      });
    }
  }
  return out;
}

/** The table of the team page, then the reinstatement forms its rows open. */
function teamTable(env: PageEnv, t: I18n, f: Frame, name: string, r: TeamReply, reload: () => Promise<void>): Child[] {
  const forms: HTMLElement[] = [];
  const words: ActionWords = (a) => t.label(`team.action.${a}`);
  const table = dataTable<TeamRow>({
    id: "team-rows",
    caption: t.label("team.table.caption", { name }),
    primary: { header: t.label("team.col.name"), cell: (row) => ({ title: row.displayName, detail: row.email }) },
    columns: [
      { header: t.label("team.col.role"), cell: (row) => [roleText(t, row.role)] },
      {
        header: t.label("team.col.status"),
        kind: "badges",
        cell: (row) => [badge({ tone: statusTone(row), text: statusText(t, row) }), ...ruleHelp(row.rule)],
      },
      { header: t.label("team.col.dates"), cell: (row) => [datesText(t, row)] },
    ],
    rows: r.rows,
    rowHooks: (row) => ({
      data: { "data-key": keyOf(row), "data-account": row.account ?? "", "data-status": row.status, "data-role": row.role },
    }),
    actions: {
      header: t.label("team.col.actions"),
      menuLabel: t.label("team.col.actions"),
      menuName: (row) => t.label("team.menu.name", { who: whoOf(t, row.displayName, row.email) }),
      of: (row) => {
        const who = whoOf(t, row.displayName, row.email);
        const title = t.label("team.reinstate.title", { role: roleText(t, row.role), who });
        return roleMenu(env, t, f, row, r.actions, reload, words, title, forms);
      },
      onFailure: f.failed,
    },
    missing: t.label("team.missing"),
    empty: { icon: "users", title: t.label("team.none_title"), text: t.label("team.none") },
  });
  return [table, ...forms];
}

/** The invitation form of the team page (`creator.invite`). */
function inviteForm(env: PageEnv, t: I18n, f: Frame, p: string, reload: () => Promise<void>): HTMLElement {
  const email = inputEl({ id: "team-invite-email", type: "email", autocomplete: "off", spellcheck: "false" });
  const role = selectEl(
    { id: "team-invite-role", name: "team-invite-role" },
    ROLES.map((r) => h("option", { value: r }, [roleText(t, r)])),
  );
  const submit = button({ kind: "submit", id: "team-invite-submit", label: t.label("team.invite.submit"), variant: "primary" });
  const form = formEl("team-invite-form", [
    h("div", { class: "fstp-field" }, [...labelWithHelp("team-invite-email", t.label("team.invite.email"), "help.invite.email"), email]),
    h("div", { class: "fstp-field" }, [...labelWithHelp("team-invite-role", t.label("team.invite.role"), "help.invite.role"), role]),
    submit,
  ]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const address = email.value.trim();
    if (!plausibleEmail(address)) {
      f.alert(t.label("team.invite.email_invalid"));
      email.focus();
      return;
    }
    const done = await act(env, "creator.invite", { programme: p }, { email: address, role: role.value }, anyObject);
    if (!done.ok) {
      f.problem(done.problem);
      return;
    }
    await reload();
    f.status(t.label("team.invite.sent", { email: address }));
  }, f.failed);
  return form;
}

async function mountTeam(env: PageEnv, p: string): Promise<void> {
  const t = labels(env);
  const f = frame(env, t, t.label("team.title"));
  const load = async (): Promise<void> => {
    const r = await readOp(env, "team.list", { programme: p }, (v): v is unknown => decodeTeam(v, p) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(TEAM_PATHS.home, t.label("team.back"))])]);
      return;
    }
    const data = decodeTeam(r.data, p);
    if (data === null) {
      f.problem({ kind: "failed", reason: "invalid_response" });
      return;
    }
    // R-NF-04: the programme by its saved name, never by its number.
    const name = (await programmeNames()).get(p) ?? t.label("team.programme.this");
    const body: Child[] = [h("p", {}, [t.label("team.intro", { name })])];
    if (data.actions.some((a) => a !== "invite")) {
      body.push(h("p", { class: "fstp-hint" }, [t.label("team.action.step_up")]));
    }
    body.push(...teamTable(env, t, f, name, data, load));
    if (data.actions.includes("invite")) {
      body.push(card({ id: "team-invite", titleId: "team-invite-heading", title: t.label("team.invite.heading"), body: [inviteForm(env, t, f, p, load)] }));
    }
    body.push(
      h("p", {}, [link(TEAM_PATHS.members, t.label("team.members_link"))]),
      h("p", {}, [link(TEAM_PATHS.account, t.label("team.account_link"))]),
      h("p", {}, [link(TEAM_PATHS.home, t.label("team.back"))]),
    );
    f.show(body);
  };
  await load();
}

/** The badges of one member's roles: tenant admin first, then each role with its status and its rule. */
function roleBadges(t: I18n, m: Member, names: ReadonlyMap<string, string>): Child[] {
  const out: Child[] = m.tenantAdmin ? [badge({ tone: "neutral", text: t.label("team.tenant_admin") })] : [];
  for (const r of m.roles) {
    const status = statusText(t, r);
    const role = roleText(t, r.role);
    const text =
      r.programme === null
        ? t.label("team.member.tenant_role", { role, status })
        : t.label("team.member.role", { role, name: names.get(r.programme) ?? t.label("team.programme.unnamed"), status });
    out.push(badge({ tone: statusTone(r), text, data: { "data-key": keyOf(r), "data-status": r.status } }), ...ruleHelp(r.rule));
  }
  return out;
}

/** The links to the team page of each programme where the member holds a role, once each. */
function teamLinks(t: I18n, m: Member, names: ReadonlyMap<string, string>): Child[] {
  const programmes = [...new Set(m.roles.flatMap((r) => (r.programme === null ? [] : [r.programme])))];
  return programmes.map((p) => link(TEAM_PATHS.team(p), t.label("team.member.team_link", { name: names.get(p) ?? t.label("team.programme.unnamed") })));
}

/** The table of the member page, then the reinstatement forms its rows open. */
function membersTable(env: PageEnv, t: I18n, f: Frame, r: MembersReply, reload: () => Promise<void>, names: ReadonlyMap<string, string>): Child[] {
  const forms: HTMLElement[] = [];
  const table = dataTable<Member>({
    id: "members-rows",
    caption: t.label("team.members.caption"),
    primary: { header: t.label("team.col.name"), cell: (m) => ({ title: m.displayName, detail: m.email }) },
    columns: [
      { header: t.label("team.col.roles"), kind: "badges", cell: (m) => roleBadges(t, m, names) },
      { header: t.label("team.col.teams"), kind: "badges", cell: (m) => teamLinks(t, m, names) },
    ],
    rows: r.members,
    rowHooks: (m) => ({ data: { "data-account": m.account } }),
    actions: {
      header: t.label("team.col.actions"),
      menuLabel: t.label("team.col.actions"),
      menuName: (m) => t.label("team.menu.name", { who: whoOf(t, m.displayName, m.email) }),
      of: (m) => {
        const who = whoOf(t, m.displayName, m.email);
        const roles = m.roles.flatMap((role) => {
          const name = role.programme === null ? "" : (names.get(role.programme) ?? t.label("team.programme.unnamed"));
          const what = { role: roleText(t, role.role), name };
          const words: ActionWords = (a) => t.label(`team.member.action.${a}`, what);
          const title = t.label("team.member.reinstate_title", { ...what, who });
          return roleMenu(env, t, f, role, r.actions, reload, words, title, forms);
        });
        return [verifyAction(t, f, m.account), ...roles];
      },
      onFailure: f.failed,
    },
    missing: t.label("team.missing"),
    empty: { icon: "users", title: t.label("team.members.none_title"), text: t.label("team.members.none") },
  });
  return [table, ...forms];
}

/** The applicants a tenant admin may verify, each with its action. Empty for anyone the cell refuses. */
function applicantsSection(t: I18n, f: Frame, people: readonly PersonRow[]): Child[] {
  if (people.length === 0) return [];
  const roleOf = (r: string): Label => {
    const known = ["applicant", "applicant_team_member", "guardian"].includes(r);
    return t.label(known ? `team.verify.role.${r}` : "team.verify.role.other");
  };
  return [
    h("h2", { id: "verify-applicants" }, [t.label("team.verify.applicants")]),
    h("p", {}, [t.label("team.verify.applicants_intro")]),
    dataTable<PersonRow>({
      id: "verify-applicant-list",
      caption: t.label("team.verify.caption"),
      primary: {
        header: t.label("team.verify.col.person"),
        cell: (p) => ({
          title: p.proposal === null ? t.label("team.verify.staff") : t.label("team.verify.proposal", { proposal: p.proposal }),
          detail: t.label("team.verify.account", { account: p.account }),
        }),
      },
      columns: [
        { header: t.label("team.col.role"), cell: (p) => [roleOf(p.role)] },
        {
          header: t.label("team.verify.col.request"),
          kind: "badges",
          cell: (p) => [p.requested ? badge({ tone: "warning", text: t.label("team.verify.asked") }) : badge({ tone: "neutral", text: t.label("team.verify.not_asked") })],
        },
      ],
      rows: people,
      rowHooks: (p) => ({ data: { "data-account": p.account, "data-proposal": p.proposal ?? "", "data-requested": String(p.requested) } }),
      actions: {
        header: t.label("team.col.actions"),
        menuLabel: t.label("team.col.actions"),
        menuName: (p) => t.label("team.menu.name", { who: t.label("team.verify.account", { account: p.account }) }),
        of: (p) => [verifyAction(t, f, p.account, p.proposal)],
        onFailure: f.failed,
      },
      missing: t.label("team.missing"),
      empty: { title: t.label("team.verify.applicants"), text: t.label("team.verify.applicants_intro") },
    }),
  ];
}

async function mountMembers(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f = frame(env, t, t.label("team.members_title"));
  const load = async (): Promise<void> => {
    const r = await readOp(env, "admin.members", {}, (v): v is unknown => decodeMembers(v) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(TEAM_PATHS.home, t.label("team.back"))])]);
      return;
    }
    const data = decodeMembers(r.data);
    if (data === null) {
      f.problem({ kind: "failed", reason: "invalid_response" });
      return;
    }
    const peopleReply = await get(VERIFICATION_PEOPLE);
    const people = peopleReply.status === 200 ? (decodePeople(peopleReply.body) ?? []) : [];
    const names = await programmeNames();
    f.show([
      h("p", {}, [t.label("team.members_intro")]),
      h("p", { class: "fstp-hint" }, [t.label("team.action.step_up")]),
      ...membersTable(env, t, f, data, load, names),
      ...applicantsSection(t, f, people),
      h("p", {}, [link(TEAM_PATHS.account, t.label("team.account_link"))]),
      h("p", {}, [link(TEAM_PATHS.home, t.label("team.back"))]),
    ]);
  };
  await load();
}

const plain = (name: string, pattern: string): RouteDef => ({ name, pattern, segments: {} });

/** The team and member pages. */
export const TEAM_PAGES: readonly JudgingPage[] = [
  {
    route: idRoute("admin.team", "/app/programmes/{programme}/team", ["programme"]),
    mount: (env, params) => mountTeam(env, params["programme"] ?? ""),
  },
  { route: plain("admin.members", TEAM_PATHS.members), mount: (env) => mountMembers(env) },
];

/** Mounts the team or member page for `path`. False, and nothing rendered, for any other path. */
export async function mountTeamPages(env: PageEnv, path: string): Promise<boolean> {
  const m = createRouter(TEAM_PAGES.map((p) => p.route)).match(path);
  const page = m === null ? undefined : TEAM_PAGES.find((p) => p.route.name === m.name);
  if (m === null || page === undefined) {
    return false;
  }
  await page.mount(env, m.params);
  return true;
}
