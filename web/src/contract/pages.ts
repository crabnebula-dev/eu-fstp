// The contract page (lane L-UI1; M5 design sections 3, 5 and 6;
// `docs/design/10-post-grant-screens.md` "Contracts after negotiation"):
// the versions with their signature state beside each badge (I-96), clause
// changes (R-CT-04), sending, signing through the P-30 cascade, advanced
// signature approval, and declining before a grantee signature (R-NG-04).
//
// The page never creates a signature. It asks the cell to sign through
// the signing service for the route the person chose (I-30), and the
// cell decides who may sign (SoD-03).

import { h, type Child } from "../core/dom.js";
import type { I18n } from "../core/i18n.js";
import { frame, guarded, idRoute, readOp, type JudgingPage } from "../reviewer/kit.js";
import { GRANT_PATHS, act, anyObject, badge, can, facts, labels, link, rolesOrNull, type Frame, type PageEnv } from "../grant/kit.js";
import {
  ROUTES,
  advancedBody,
  changeBody,
  decideBody,
  decodeContract,
  decodeDrawn,
  parseClause,
  reasonBody,
  signBody,
  type ContractView,
  type Route,
  type Version,
} from "../grant/models.js";
import { formEl, inlineField, onSubmit, selectField, textField } from "../ui/form.js";
import { dataTable } from "../ui/list.js";
import type { MenuAction } from "../ui/menu.js";
import { button } from "../ui/button.js";
import { card } from "../ui/layout.js";

const STATES = ["drafted", "sent", "signed_by_grantee", "effective", "amendment_pending", "superseded", "terminated"];

/** The chip of a contract state: one translated label, the code kept hidden (I-96). */
export function contractStateBadge(t: I18n, s: string): HTMLElement {
  return badge(STATES.includes(s) ? t.label(`contract.state.${s}`) : s, s);
}

const stateBadge = contractStateBadge;

function versionSection(t: I18n, v: Version): HTMLElement {
  return card({ id: `contract-version-${String(v.version)}`, titleId: `contract-version-${String(v.version)}-heading`, title: t.label("contract.version", { n: String(v.version) }), body: [
    facts([
      [t.label("contract.version_state"), stateBadge(t, v.state)],
      [t.label("contract.version_revisions"), String(v.revisions)],
      [t.label("contract.version_digest"), v.digest === null ? "-" : h("code", {}, [v.digest])],
    ]),
    h("table", { id: `contract-parties-${String(v.version)}` }, [
      h("caption", {}, [t.label("contract.parties", { n: String(v.version) })]),
      h("thead", {}, [
        h("tr", {}, [
          h("th", { scope: "col" }, [t.label("contract.party_col")]),
          h("th", { scope: "col" }, [t.label("contract.party_role")]),
          h("th", { scope: "col" }, [t.label("contract.party_signed")]),
        ]),
      ]),
      h(
        "tbody",
        {},
        v.parties.map((p) =>
          h("tr", { "data-party": p.field }, [
            h("th", { scope: "row" }, [p.field, p.mine ? ` ${t.label("contract.you")}` : ""]),
            h("td", {}, [t.label(`contract.role.${p.role}`)]),
            h("td", {}, [badge(p.signed ? t.label("contract.signed") : t.label("contract.not_signed"), p.signed ? "signed" : "unsigned")]),
          ]),
        ),
      ),
    ]),
    h("p", { class: "text-sm" }, [t.label("contract.version_immutable")]),
  ] });
}

function changesSection(env: PageEnv, t: I18n, f: Frame, c: ContractView, v: Version, reload: () => Promise<void>): HTMLElement {
  const contract = c.contract ?? "";
  const decide = (n: number, accept: boolean): MenuAction => ({
    id: `contract-change-${accept ? "accept" : "reject"}-${String(n)}`,
    label: t.label(accept ? "contract.changes.accept" : "contract.changes.reject", { n: String(n) }),
    onPress: async () => {
      f.clearAlert();
      const r = await act(env, "contract.decide_change", { contract, clause: String(n) }, decideBody(accept), anyObject);
      if (!r.ok) {
        f.problem(r.problem);
        return;
      }
      await reload();
      f.status(t.label("contract.changes.accepted"));
    },
  });
  const table = dataTable<number>({
    caption: t.label("contract.changes.caption"),
    primary: { header: t.label("contract.changes.col_clause"), cell: (n) => ({ title: t.label("contract.changes.clause", { n: String(n) }) }) },
    columns: [{ header: t.label("contract.changes.col_state"), cell: () => [t.label("contract.changes.waiting")] }],
    rows: v.open_changes,
    rowHooks: (n) => ({ data: { "data-change": String(n) } }),
    actions: {
      header: t.label("contract.changes.actions"),
      menuLabel: t.label("contract.changes.actions"),
      menuName: (n) => t.label("contract.changes.actions_for", { n: String(n) }),
      of: (n) => [decide(n, true), decide(n, false)],
      onFailure: f.failed,
    },
    missing: t.label("contract.changes.missing"),
    empty: { title: t.label("contract.changes.none_title"), text: t.label("contract.changes.none") },
  });
  return card({ id: "contract-changes", titleId: "contract-changes-heading", title: t.label("contract.changes.heading"), body: [
    h("p", {}, [t.label("contract.changes.intro")]),
    table,
  ] });
}

function proposeSection(env: PageEnv, t: I18n, f: Frame, c: ContractView, reload: () => Promise<void>): HTMLElement {
  const clause = textField({ id: "contract-propose-clause", label: t.label("contract.propose.clause"), autocomplete: "off", extra: { inputmode: "numeric" } });
  const text = textField({ id: "contract-propose-text", label: t.label("contract.propose.text"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "contract-propose-submit", label: t.label("contract.propose.submit"), variant: "primary" });
  const form = formEl("contract-propose-form", [clause.root, text.root, submit]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const n = parseClause(clause.control.value);
    if (n === null || text.control.value.trim() === "") {
      f.alert(t.label("contract.propose.err"));
      return;
    }
    const r = await act(env, "contract.propose_change", { contract: c.contract ?? "" }, changeBody(n, text.control.value), anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("contract.propose.done"));
  }, f.failed);
  return card({ id: "contract-propose", titleId: "contract-propose-heading", title: t.label("contract.propose.heading"), body: [form] });
}

function signSection(env: PageEnv, t: I18n, f: Frame, c: ContractView, reload: () => Promise<void>): HTMLElement {
  const route = selectField({
    id: "contract-sign-route",
    name: "route",
    label: t.label("contract.sign.route"),
    options: ROUTES.map((r) => h("option", { value: r }, [t.label(`contract.sign.route.${r}`)])),
  });
  const submit = button({ kind: "submit", id: "contract-sign-submit", label: t.label("contract.sign.submit"), variant: "primary" });
  const form = formEl("contract-sign-form", [inlineField(route, submit)]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const chosen = ROUTES.find((r) => r === route.control.value) as Route | undefined;
    if (chosen === undefined) {
      return;
    }
    const r = await act(env, "contract.sign", { contract: c.contract ?? "" }, signBody(chosen), anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("contract.sign.done"));
  }, f.failed);
  return card({ id: "contract-sign", titleId: "contract-sign-heading", title: t.label("contract.sign.heading"), body: [h("p", {}, [t.label("contract.sign.intro")]), form] });
}

function advancedSection(env: PageEnv, t: I18n, f: Frame, c: ContractView, v: Version, reload: () => Promise<void>): HTMLElement {
  const party = selectField({
    id: "contract-advanced-party",
    name: "party",
    label: t.label("contract.advanced.party"),
    options: v.parties.map((p) => h("option", { value: p.field }, [p.field])),
  });
  const reason = textField({ id: "contract-advanced-reason", label: t.label("contract.advanced.reason"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "contract-advanced-submit", label: t.label("contract.advanced.submit"), variant: "primary" });
  const form = formEl("contract-advanced-form", [
    party.root,
    reason.root,
    submit,
  ]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = advancedBody(party.control.value, reason.control.value);
    if (!body.ok) {
      f.alert(t.label("contract.advanced.err"));
      return;
    }
    const r = await act(env, "contract.approve_advanced", { contract: c.contract ?? "" }, body.value, anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("contract.advanced.done"));
  }, f.failed);
  return card({ id: "contract-advanced", titleId: "contract-advanced-heading", title: t.label("contract.advanced.heading"), body: [h("p", {}, [t.label("contract.advanced.intro")]), form] });
}

function declineSection(env: PageEnv, t: I18n, f: Frame, c: ContractView, proposal: string): HTMLElement {
  const reason = textField({ id: "contract-decline-reason", label: t.label("contract.decline.reason"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "contract-decline-submit", label: t.label("contract.decline.submit"), variant: "primary" });
  const form = formEl("contract-decline-form", [inlineField(reason, submit)]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = reasonBody(reason.control.value);
    if (body === null) {
      f.alert(t.label("contract.decline.err"));
      return;
    }
    const r = await act(env, "contract.decline", { contract: c.contract ?? "" }, body, anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    f.status(t.label("contract.decline.done"));
    env.navigate(GRANT_PATHS.grant(proposal));
  }, f.failed);
  return card({ id: "contract-decline", titleId: "contract-decline-heading", title: t.label("contract.decline.heading"), body: [h("p", {}, [t.label("contract.decline.intro")]), form] });
}

async function mountContract(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const f = frame(env, t, t.label("contract.title"));
  const render = async (): Promise<void> => {
    const r = await readOp(env, "contract.view", { proposal }, (v): v is ContractView => decodeContract(v) !== null);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(GRANT_PATHS.grant(proposal), t.label("contract.back"))])]);
      return;
    }
    const c = decodeContract(r.data);
    if (c === null) {
      return;
    }
    const roles = await rolesOrNull();
    const pm = can(roles, "programme_manager");
    const lead = can(roles, "applicant", proposal);
    const body: Child[] = [h("p", {}, [link(GRANT_PATHS.grant(proposal), t.label("contract.back"))])];
    if (c.contract === null || c.status === null) {
      body.push(h("p", { id: "contract-none" }, [t.label("contract.none")]));
      if (pm) {
        const b = button({ kind: "action", id: "contract-draft-submit", label: t.label("contract.draft.submit"), variant: "secondary", onPress: async () => {
          f.clearAlert();
          const d = await act(env, "contract.draft", { proposal }, {}, (v) => decodeDrawn(v, "contract"));
          if (!d.ok) {
            f.problem(d.problem);
            return;
          }
          await render();
          f.status(t.label("contract.draft.done"));
        }, onFailure: f.failed });
        b.className = "fstp-primary";
        body.push(card({ id: "contract-draft", titleId: "contract-draft-heading", title: t.label("contract.draft.heading"), body: [h("p", {}, [t.label("contract.draft.intro")]), b] }));
      }
      f.show(body);
      return;
    }
    body.push(h("p", { id: "contract-status" }, [t.label("contract.status"), ": ", stateBadge(t, c.status)]));
    const latest = c.versions[c.versions.length - 1];
    for (const v of c.versions) {
      body.push(versionSection(t, v));
    }
    if (latest !== undefined) {
      const editable = latest.state === "drafted" || latest.state === "sent";
      const mine = latest.parties.some((p) => p.mine && !p.signed);
      const signing = latest.state === "sent" || latest.state === "signed_by_grantee";
      const anySigned = c.versions.some((v) => v.parties.some((p) => p.signed));
      if (editable && (pm || lead)) {
        body.push(changesSection(env, t, f, c, latest, render));
        body.push(proposeSection(env, t, f, c, render));
      }
      if (latest.state === "drafted" && pm && latest.open_changes.length === 0) {
        const b = button({ kind: "action", id: "contract-send-submit", label: t.label("contract.send.submit"), variant: "secondary", onPress: async () => {
          f.clearAlert();
          const s = await act(env, "contract.send", { contract: c.contract ?? "" }, {}, anyObject);
          if (!s.ok) {
            f.problem(s.problem);
            return;
          }
          await render();
          f.status(t.label("contract.send.done"));
        }, onFailure: f.failed });
        b.className = "fstp-primary";
        body.push(card({ id: "contract-send", titleId: "contract-send-heading", title: t.label("contract.send.heading"), body: [h("p", {}, [t.label("contract.send.intro")]), b] }));
      }
      if (signing && mine) {
        body.push(signSection(env, t, f, c, render));
      }
      if (signing && pm) {
        body.push(advancedSection(env, t, f, c, latest, render));
      }
      if (editable && lead && !anySigned) {
        body.push(declineSection(env, t, f, c, proposal));
      }
      if (c.status === "terminated") {
        body.push(h("p", { id: "contract-sealed" }, [t.label("contract.sealed_off")]));
      }
    }
    f.show(body);
  };
  await guarded(f, render);
}

/** The contract pages, each with its route below `/app/`. */
export const CONTRACT_PAGES: readonly JudgingPage[] = [
  { route: idRoute("contract.view", "/app/grants/{proposal}/contract", ["proposal"]), mount: (env, p) => mountContract(env, p) },
];

