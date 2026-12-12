// The grant pages (lane L-UI1; M5 design sections 1.2, 5 and 6): the list
// of grants a person reaches, and the overview of one grant with the
// negotiation actions: amount determination (R-NG-03), acceptance and
// approval (NOTE 9), milestone closure (I-64), termination, and the
// links to the contract, the payment requests and the vault pages for
// bank details and hardship evidence (I-33, R-PR-04).
//
// Every action shows only to the role that holds it. The cell decides
// each action again, so a refusal shows its rule and nothing else.

import { moneyWords, stateWords } from "../ui/format.js";
import { h, type Child } from "../core/dom.js";
import type { I18n } from "../core/i18n.js";
import { frame, guarded, idRoute, list, isAssignmentSummary, readOp, type JudgingPage } from "../reviewer/kit.js";
import { GRANT_PATHS, act, anyObject, badge, can, facts, isVaultUrl, labels, link, rolesOrNull, type Frame, type PageEnv } from "./kit.js";
import {
  decodeGrantList,
  decodeDetermination,
  decodeOverview,
  decodeToSign,
  decodeRedirect,
  closeBody,
  determinationBody,
  determineBody,
  isIdText,
  reasonBody,
  type Overview,
  type DeterminationView,
  type GrantRow,
  type ToSignRow,
} from "./models.js";
import { isStateTag } from "../reviewer/kit.js";
import { emptyState } from "../ui/feedback.js";
import { button } from "../ui/button.js";
import { formEl, inlineField, onSubmit, textField } from "../ui/form.js";
import { card } from "../ui/layout.js";
import { linkRows, missingValue } from "../ui/list.js";

// ---------------------------------------------------------------------------
// The list of grants
// ---------------------------------------------------------------------------

interface Row {
  readonly proposal: string;
  readonly title: string;
  /** The formal state, when the cell named it. */
  readonly state: string | null;
}

function stateBadge(t: I18n, state: string): HTMLElement {
  return badge(isStateTag(state) ? stateWords(state) : state, state);
}

function rowsOf(t: I18n, group: string, rows: readonly Row[]): HTMLElement {
  return h("section", { class: "card", "aria-labelledby": `${group}-heading` }, [
    h("h2", { id: `${group}-heading` }, [t.label(`grant.hub.${group}`)]),
    h(
      "ul",
      { class: "fstp-list" },
      rows.map((r) =>
        h("li", { "data-grant": r.proposal }, [
          h("a", { href: GRANT_PATHS.grant(r.proposal) }, [
            r.title === "" ? t.label("grant.hub.row", { id: r.proposal }) : t.label("grant.hub.row_titled", { id: r.proposal, title: r.title }),
          ]),
          ...(r.state === null ? [] : [" ", stateBadge(t, r.state)]),
        ]),
      ),
    ),
  ]);
}

/** The contracts awaiting the caller's signature, each linked to its contract page (P-30). */
export function toSignSection(t: I18n, rows: readonly ToSignRow[]): HTMLElement {
  return h("section", { class: "card", id: "grant-to-sign", "aria-labelledby": "grant-to-sign-heading" }, [
    h("h2", { id: "grant-to-sign-heading" }, [t.label("grant.hub.to_sign")]),
    h(
      "ul",
      { class: "fstp-list" },
      rows.map((r) =>
        h("li", { "data-contract": r.contract }, [
          link(GRANT_PATHS.contract(r.proposal), t.label("grant.hub.to_sign_row", { id: r.proposal, version: String(r.version) })),
          " ",
          badge(t.label(`grant.hub.to_sign_${r.state}`), r.state),
        ]),
      ),
    ),
  ]);
}

/** Mounts `/app/grants`: the caller's grants and contracts to sign from the cell's lists, and a form to open one by number. */
async function mountHub(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f = frame(env, t, t.label("grant.hub.title"));
  await guarded(f, async () => {
    const mine: Row[] = [];
    const board: Row[] = [];
    const assigned: Row[] = [];
    const seen = new Set<string>();
    const add = (to: Row[], r: Row): void => {
      if (!seen.has(r.proposal)) {
        seen.add(r.proposal);
        to.push(r);
      }
    };
    // M5 reads follow-up: the cell lists exactly the grants `grant.overview` serves the caller.
    const g = await readOp(env, "grant.list_mine", {}, (v): v is readonly GrantRow[] => decodeGrantList(v) !== null);
    if (g.ok) {
      for (const r of decodeGrantList(g.data) ?? []) {
        // R-PR-08, SoD-12 (2026-11-13): the assigned reviewer reads the overview after NEGOTIATION.
        add(r.via === "team" || r.via === "former_team" ? mine : r.via === "assigned_reviewer" ? assigned : board, { proposal: r.proposal, title: "", state: r.state });
      }
    } else {
      f.problem(g.problem);
    }
    const a = await readOp(env, "me.assignments", {}, list(isAssignmentSummary));
    if (a.ok) {
      for (const s of a.data.filter((x) => x.kind === "reviewer")) {
        add(assigned, { proposal: s.proposal, title: "", state: null });
      }
    }
    const s = await readOp(env, "contract.awaiting_me", {}, (v): v is readonly ToSignRow[] => decodeToSign(v) !== null);
    const toSign = s.ok ? (decodeToSign(s.data) ?? []) : [];
    const none = mine.length + board.length + assigned.length === 0;
    // Under the empty state's words "Proposal number" is enough; under a list the label says what the field does.
    const input = textField({ id: "grant-open-number", label: t.label(none ? "grant.hub.open_label" : "grant.hub.open_by_number"), autocomplete: "off", extra: { inputmode: "numeric" } });
    const submit = button({ kind: "submit", id: "grant-open-submit", label: t.label("grant.hub.open_submit"), variant: "primary" });
    // The field and its button share one row and one height (inlineField).
    const form = formEl("grant-open-form", [inlineField(input, submit)]);
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const v = input.control.value.trim();
      if (v === "") {
        input.control.focus();
        return;
      }
      if (!isIdText(v)) {
        f.alert(t.label("grant.hub.open_err"));
        return;
      }
      env.navigate(GRANT_PATHS.grant(v));
    });
    const body: Child[] = [h("p", {}, [t.label("grant.hub.intro")])];
    if (toSign.length > 0) {
      body.push(toSignSection(t, toSign));
    }
    for (const [grp, rows] of [["mine", mine], ["board", board], ["assigned", assigned]] as const) {
      if (rows.length > 0) {
        body.push(rowsOf(t, grp, rows));
      }
    }
    // One block: with no grant the field is the empty state's action;
    // with grants it is a quiet row under the lists.
    if (none) {
      body.push(emptyState({ icon: "hand-coins", title: t.label("grant.hub.none_title"), text: t.label("grant.hub.none"), actions: [form], attrs: { id: "grant-hub-none" } }));
    } else {
      body.push(h("div", { id: "grant-open" }, [form]));
    }
    f.show(body);
  });
}

// ---------------------------------------------------------------------------
// One grant
// ---------------------------------------------------------------------------

function deductionRows(t: I18n, n: number): { readonly root: HTMLElement; readonly amount: HTMLInputElement; readonly reason: HTMLInputElement } {
  const a = textField({ id: `grant-deduction-amount-${String(n)}`, label: t.label("grant.determine.deduction_amount", { n: String(n) }), autocomplete: "off", extra: { inputmode: "decimal" } });
  const r = textField({ id: `grant-deduction-reason-${String(n)}`, label: t.label("grant.determine.deduction_reason", { n: String(n) }), autocomplete: "off" });
  return { root: h("div", { class: "fstp-field-group" }, [a.root, r.root]), amount: a.control, reason: r.control };
}

function determineSection(env: PageEnv, t: I18n, f: Frame, o: { readonly proposal: string; readonly agreedPlan: string | null }, reload: () => Promise<void>): HTMLElement {
  const plan = textField({ id: "grant-determine-plan", label: t.label("grant.determine.plan"), autocomplete: "off", extra: { inputmode: "numeric", value: o.agreedPlan ?? "" } });
  const rows: ReturnType<typeof deductionRows>[] = [];
  const slot = h("div", { id: "grant-deductions" });
  const addRow = (): void => {
    const r = deductionRows(t, rows.length + 1);
    rows.push(r);
    slot.append(r.root);
  };
  const more = button({ kind: "plain", id: "grant-determine-add", label: t.label("grant.determine.add"), variant: "secondary" });
  more.addEventListener("click", () => {
    if (rows.length < 4) {
      addRow();
    }
  });
  const submit = button({ kind: "submit", id: "grant-determine-submit", label: t.label("grant.determine.submit"), variant: "primary" });
  const form = formEl("grant-determine-form", [plan.root, slot, more, submit]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const typed = rows.filter((r) => r.amount.value.trim() !== "" || r.reason.value.trim() !== "");
    const built = determineBody(
      plan.control.value.trim(),
      typed.map((r) => ({ amount: r.amount.value.trim(), reason: r.reason.value })),
    );
    if (!built.ok) {
      f.alert(isIdText(plan.control.value.trim()) ? t.label("grant.determine.err_deduction") : t.label("grant.determine.err_plan"));
      return;
    }
    const r = await act(env, "grant.determine_amount", { proposal: o.proposal }, built.value, anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("grant.determine.done"));
  }, f.failed);
  return card({ id: "grant-determine", titleId: "grant-determine-heading", title: t.label("grant.determine.heading"), body: [h("p", {}, [t.label("grant.determine.intro")]), form] });
}

function confirmSection(
  env: PageEnv,
  t: I18n,
  f: Frame,
  o: Overview,
  kind: "accept" | "approve",
  reload: () => Promise<void>,
): HTMLElement {
  const b = button({ kind: "action", id: `grant-${kind}-submit`, label: t.label(`grant.${kind}.submit`), variant: "secondary", onPress: async () => {
    f.clearAlert();
    if (o.determination === null) {
      return;
    }
    const r = await act(env, `grant.${kind}`, { proposal: o.proposal }, determinationBody(o.determination), anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label(`grant.${kind}.done`));
  }, onFailure: f.failed });
  b.className = "fstp-primary";
  return card({ id: `grant-${kind}`, titleId: `grant-${kind}-heading`, title: t.label(`grant.${kind}.heading`), body: [h("p", {}, [t.label(`grant.${kind}.intro`)]), b] });
}

function closeSection(env: PageEnv, t: I18n, f: Frame, o: Overview, reload: () => Promise<void>): HTMLElement {
  const ms = textField({ id: "grant-close-milestone", label: t.label("grant.close.milestone"), autocomplete: "off", extra: { inputmode: "numeric" } });
  const reason = textField({ id: "grant-close-reason", label: t.label("grant.close.reason"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "grant-close-submit", label: t.label("grant.close.submit"), variant: "primary" });
  const form = formEl("grant-close-form", [ms.root, reason.root, submit]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = closeBody(reason.control.value);
    const m = ms.control.value.trim();
    if (body === null || !isIdText(m)) {
      f.alert(t.label("grant.close.err"));
      return;
    }
    const r = await act(env, "milestone.close", { proposal: o.proposal, milestone: m }, body, anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("grant.close.done"));
  }, f.failed);
  return card({ id: "grant-close", titleId: "grant-close-heading", title: t.label("grant.close.heading"), body: [h("p", {}, [t.label("grant.close.intro")]), form] });
}

function terminateSection(env: PageEnv, t: I18n, f: Frame, o: Overview, reload: () => Promise<void>): HTMLElement {
  const reason = textField({ id: "grant-terminate-reason", label: t.label("grant.terminate.reason"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "grant-terminate-submit", label: t.label("grant.terminate.submit"), variant: "danger" });
  const form = formEl("grant-terminate-form", [inlineField(reason, submit)]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = reasonBody(reason.control.value);
    if (body === null) {
      f.alert(t.label("grant.terminate.err"));
      return;
    }
    const r = await act(env, "grant.terminate", { proposal: o.proposal }, body, anyObject);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    await reload();
    f.status(t.label("grant.terminate.done"));
  }, f.failed);
  return card({ id: "grant-terminate", titleId: "grant-terminate-heading", title: t.label("grant.terminate.heading"), body: [h("p", {}, [t.label("grant.terminate.intro")]), form] });
}

/** A vault ticket button: asks for the ticket and opens the vault page (I-17, I-86). */
function vaultButton(env: PageEnv, t: I18n, f: Frame, id: string, op: string, o: Overview, labelId: string): HTMLButtonElement {
  return button({ kind: "action", id, label: t.label(labelId), variant: "secondary", onPress: async () => {
    f.clearAlert();
    const r = await act(env, op, { proposal: o.proposal }, {}, decodeRedirect);
    if (!r.ok) {
      f.problem(r.problem);
      return;
    }
    if (!isVaultUrl(r.data, location)) {
      f.alert(t.label("grant.bank.bad_redirect"));
      return;
    }
    f.status(t.label("grant.bank.opening"));
    location.assign(r.data);
  }, onFailure: f.failed });
}

function bankSection(env: PageEnv, t: I18n, f: Frame, o: Overview, lead: boolean, finance: boolean): HTMLElement {
  const buttons: HTMLElement[] = [];
  if (lead) {
    buttons.push(vaultButton(env, t, f, "grant-bank-set", "vault.bank.set", o, "grant.bank.set"));
    buttons.push(vaultButton(env, t, f, "grant-bank-dispute", "vault.bank.dispute", o, "grant.bank.dispute"));
    buttons.push(vaultButton(env, t, f, "grant-hardship-submit", "vault.hardship.submit", o, "grant.bank.hardship_submit"));
  }
  if (finance) {
    buttons.push(vaultButton(env, t, f, "grant-bank-verify", "vault.bank.verify", o, "grant.bank.verify"));
    buttons.push(vaultButton(env, t, f, "grant-hardship-verify", "vault.hardship.verify", o, "grant.bank.hardship_verify"));
  }
  return card({ id: "grant-bank", titleId: "grant-bank-heading", title: t.label("grant.bank.heading"), body: [
    h("p", {}, [t.label("grant.bank.intro")]),
    h("div", { class: "fstp-actions" }, buttons),
  ] });
}

async function mountGrant(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = labels(env);
  const proposal = params["proposal"] ?? "";
  const f = frame(env, t, t.label("grant.title"));
  const render = async (): Promise<void> => {
    const r = await readOp(env, "grant.overview", { proposal }, (v): v is Overview => decodeOverview(v) !== null);
    if (!r.ok) {
      // R-NG-03: the assigned reviewer reads no overview, only what the determination needs.
      const roles = await rolesOrNull();
      if (can(roles, "committee_member")) {
        const d = await readOp(env, "grant.determination_view", { proposal }, (v): v is DeterminationView => decodeDetermination(v) !== null);
        const view = d.ok ? decodeDetermination(d.data) : null;
        if (view !== null) {
          f.show(reviewerBody(env, t, f, view, render));
          return;
        }
      }
      f.problem(r.problem);
      f.show([h("p", {}, [link(GRANT_PATHS.hub, t.label("grant.link_hub"))])]);
      return;
    }
    const o = decodeOverview(r.data);
    if (o === null) {
      return;
    }
    const roles = await rolesOrNull();
    const staff = ["programme_manager", "finance_approver", "payment_releaser", "contract_signatory", "auditor"].some((r) =>
      can(roles, r as Parameters<typeof can>[1]),
    );
    const lead = can(roles, "applicant", proposal);
    // R-PR-08, SoD-12 (2026-11-13): after NEGOTIATION the assigned reviewer reads the overview
    // for the line review. The reviewer reads no contract and no payment list, so the page
    // links to Operations, where the requests to review are.
    const reviewerOnly =
      can(roles, "committee_member") && !staff && !lead && !can(roles, "applicant_team_member", proposal) && !can(roles, "guardian", proposal);
    const negotiation = o.state === "NEGOTIATION";
    // A contract exists only after the amount was accepted and approved, so those actions are past.
    const amountOpen = negotiation && o.contract === null;
    const live = o.state === "GRANTED" || o.state === "IN_EXECUTION";
    const plain = isStateTag(o.state) ? stateWords(o.state) : o.state;
    const body: Child[] = [
      h("p", { id: "grant-state", "data-state": o.state }, [badge(plain, o.state)]),
      facts([
        [t.label("grant.determination"), o.determination === null ? t.label("grant.determination_none") : h("span", { "data-reference": o.determination }, [t.label("grant.determination_set")])],
        [t.label("grant.amount"), o.amount === null ? missingValue(t.label("grant.amount_none")) : (moneyWords(o.amount) ?? o.amount)],
        [t.label("grant.paid"), moneyWords(o.paid) ?? o.paid],
        [t.label("grant.requests"), String(o.requests)],
      ]),
      h("nav", { "aria-label": t.label("grant.links") }, [
        linkRows(
          reviewerOnly
            ? [
                { href: GRANT_PATHS.operations, text: t.label("grant.link_operations_review"), itemAttrs: { id: "grant-reviewer-operations" } },
                { href: GRANT_PATHS.hub, text: t.label("grant.link_hub") },
              ]
            : [
                { href: GRANT_PATHS.contract(proposal), text: t.label("grant.link_contract") },
                { href: GRANT_PATHS.payments(proposal), text: t.label("grant.link_payments") },
                { href: `/app/proposals/${proposal}/progress`, text: t.label("grant.link_progress") },
                { href: GRANT_PATHS.hub, text: t.label("grant.link_hub") },
              ],
        ),
      ]),
    ];
    if (amountOpen && can(roles, "committee_member")) {
      body.push(determineSection(env, t, f, o, render));
    }
    if (amountOpen && o.determination !== null && lead) {
      body.push(confirmSection(env, t, f, o, "accept", render));
    }
    if (amountOpen && o.determination !== null && can(roles, "programme_manager")) {
      body.push(confirmSection(env, t, f, o, "approve", render));
    }
    if (live && can(roles, "programme_manager")) {
      body.push(closeSection(env, t, f, o, render));
    }
    if ((live || negotiation) && can(roles, "programme_manager")) {
      body.push(terminateSection(env, t, f, o, render));
    }
    const finance = can(roles, "finance_approver");
    if (live && (lead || finance)) {
      body.push(bankSection(env, t, f, o, lead, finance));
    }
    // M9 lane P2 (R-PB-02): the grantee lead chooses what the public pages show, from
    // GRANTED on. COMPLETED ended the lead's binding, so there the former team sees the link
    // too, and the cell admits only the lead.
    if ((live && lead) || (o.state === "COMPLETED" && (lead || (!staff && !reviewerOnly)))) {
      body.push(
        card({ id: "grant-visibility", titleId: "grant-visibility-heading", title: t.label("grant.visibility.link"), body: [
          h("p", {}, [t.label("grant.visibility.note_platform")]),
          link(GRANT_PATHS.visibility(proposal), t.label("grant.visibility.link")),
        ] }),
      );
    }
    f.show(body);
  };
  await guarded(f, render);
}

/**
 * The assigned reviewer's grant page (R-NG-03): the state, the plan the determination starts
 * from with its total, the current determination, and the determination form. The cell
 * serves this view in NEGOTIATION only, and computes every amount (ADR-006).
 */
function reviewerBody(env: PageEnv, t: I18n, f: Frame, v: DeterminationView, reload: () => Promise<void>): Child[] {
  const plain = isStateTag(v.state) ? stateWords(v.state) : v.state;
  return [
    h("p", { id: "grant-state", "data-state": v.state }, [badge(plain, v.state)]),
    h("p", {}, [t.label("grant.reviewer.intro")]),
    facts([
      [t.label("grant.reviewer.plan"), v.agreedPlan ?? "-"],
      [t.label("grant.reviewer.plan_total"), v.planTotal === null ? "-" : (moneyWords(v.planTotal) ?? v.planTotal)],
      [t.label("grant.determination"), v.determination === null ? t.label("grant.determination_none") : h("span", { "data-reference": v.determination }, [t.label("grant.determination_set")])],
      [t.label("grant.reviewer.granted"), v.granted === null ? "-" : (moneyWords(v.granted) ?? v.granted)],
    ]),
    determineSection(env, t, f, v, reload),
    h("p", {}, [link(GRANT_PATHS.hub, t.label("grant.link_hub"))]),
  ];
}

/** The grant pages, each with its route below `/app/`. */
export const GRANT_PAGES: readonly JudgingPage[] = [
  { route: idRoute("grant.hub", "/app/grants", []), mount: (env) => mountHub(env) },
  { route: idRoute("grant.one", "/app/grants/{proposal}", ["proposal"]), mount: (env, p) => mountGrant(env, p) },
];
