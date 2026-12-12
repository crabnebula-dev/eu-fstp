// The signatory roles and the activation of the organisation (SA-01,
// SA-02; `SPEC/02-domain/roles-and-sod.md` NOTE 5, SoD-07 and SoD-14 to
// SoD-18).
//
// - `#signatories` lists who holds Financial signatory and Legal
//   signatory (`tenant.list_signatories`). A binding is tenant-wide, so
//   no row names a programme. A tenant admin grants either role
//   (`tenant.grant_signatory`) or ends a binding (`tenant.end_signatory`).
//   Each changes an Operations role, so each needs the passkey step-up,
//   which `call` runs (I-78).
// - `#activation` shows the activation request, who made it and the
//   second tenant admin's approval (`tenant.get_activation`). One tenant
//   admin requests activation (`tenant.request_activation`) and another
//   approves it (`tenant.approve_activation`). Neither is high-risk (interim).
// - A refusal that names SoD-07, SoD-14, SoD-15, SoD-17 or SoD-18 is
//   explained in plain words from the catalogue. Every other outcome
//   shows as `report` shows it.
//
// What the signatories later approve, such as payment instructions and
// contracts, arrives in M5. These pages name none of those acts.

import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { hush, warn } from "../../creator/frame.js";
import { button } from "../../ui/button.js";
import { choice, selectField, textField } from "../../ui/form.js";
import { section } from "../../ui/layout.js";
import { anyObject, call, report, type Outcome } from "../../creator/ops.js";
import { adminLabel } from "./common.js";
import { personName, type Names } from "./people.js";
import { t } from "../i18n.js";
import {
  SIGNATORY_ROLES,
  missingSignatories,
  readActivation,
  readSignatories,
  type ActivationView,
  type AdminRow,
  type SignatoryRole,
  type SignatoryRow,
} from "../model.js";

/** The rules whose refusals the catalogue explains in plain words. */
const EXPLAINED: ReadonlySet<string> = new Set(["SoD-07", "SoD-14", "SoD-15", "SoD-17", "SoD-18"]);

/**
 * Shows the outcome of a call that did not complete in `alert`, and
 * returns true. A refusal under a signatory or activation rule is
 * explained in plain words. A done call shows nothing and returns false.
 */
export function explain(alert: HTMLElement, o: Outcome): boolean {
  if (o.kind === "refused" && o.rule !== null && EXPLAINED.has(o.rule)) {
    warn(alert, t.label(`onboarding.refusal.${o.rule}`), o.rule);
    return true;
  }
  return report(alert, o);
}

/** The name of signatory role `r`. */
export function roleName(r: SignatoryRole): Label {
  return t.label(`onboarding.signatory.role.${r}`);
}

/** Reads the signatory bindings, or shows why not in `alert`. */
export async function loadSignatories(alert: HTMLElement): Promise<SignatoryRow[] | null> {
  const o = await call("tenant.list_signatories", [], undefined, (v) => readSignatories(v) !== null);
  if (explain(alert, o) || o.kind !== "done") return null;
  return readSignatories(o.body);
}

/** Reads the activation of the organisation, or shows why not in `alert`. */
export async function loadActivation(alert: HTMLElement): Promise<ActivationView | null> {
  const o = await call("tenant.get_activation", [], undefined, (v) => readActivation(v) !== null);
  if (explain(alert, o) || o.kind !== "done") return null;
  return readActivation(o.body);
}

/** The text that says which signatory roles still need a holder, or null when both have one. */
function missingText(rows: readonly SignatoryRow[]): Label | null {
  const missing = missingSignatories(rows);
  if (missing.length === 0) return null;
  return t.label("onboarding.signatory.missing", { roles: missing.map(roleName).join(", ") });
}

/**
 * The signatory section of the Administrators step: the holders of each
 * role, a control to end each binding, and a form to grant either role.
 * `reload` draws the page again after a change.
 */
export function signatorySection(
  alert: HTMLElement,
  admins: readonly AdminRow[],
  rows: readonly SignatoryRow[],
  reload: () => Promise<void>,
  primary = false,
  names: Names = new Map(),
): HTMLElement {
  const status = h("p", { id: "signatory-status", role: "status", class: "fstp-status" });
  const failed = (): void => {
    report(alert, { kind: "failed", reason: "network" });
  };
  const groups = SIGNATORY_ROLES.map((role) => {
    const held = rows.filter((r) => r.role === role);
    const items = held.map((r) => {
      const holder = adminLabel(r.account, admins, names);
      const end = button({
        kind: "action",
        label: t.label("onboarding.signatory.end", { role: roleName(role), holder }),
        variant: "secondary",
        data: { "data-end-role": role, "data-end-account": r.account },
        onFailure: failed,
        onPress: async () => {
          hush(alert);
          const o = await call("tenant.end_signatory", [role, r.account], undefined, anyObject);
          if (explain(alert, o)) return;
          status.textContent = t.label("onboarding.signatory.ended", { role: roleName(role) });
          await reload();
        },
      });
      return h("li", { "data-account": r.account, "data-role": role }, [
        holder,
        " ",
        end,
      ]);
    });
    return section({
      data: { "data-signatory-role": role },
      titleId: `signatory-${role}-title`,
      level: 4,
      title: roleName(role),
      body: [
        items.length === 0
          ? h("p", { "data-empty": "true" }, [t.label("onboarding.signatory.none")])
          : h("ul", {}, items),
      ],
    });
  });
  const missing = missingText(rows);

  // The grant form: a tenant admin chosen from the list, or any account by number.
  const pick = selectField({
    id: "signatory-account",
    label: t.label("onboarding.signatory.account_pick"),
    options: [
      h("option", { value: "" }, [t.label("onboarding.signatory.pick")]),
      ...admins.filter((a) => !a.current).map((a) => h("option", { value: a.account }, [adminLabel(a.account, admins)])),
    ],
  });
  const other = textField({
    id: "signatory-account-other",
    label: t.label("onboarding.signatory.account_other"),
    inputmode: "numeric",
    autocomplete: "off",
    extra: { spellcheck: "false" },
  });
  const roleChoices = SIGNATORY_ROLES.map((role, i) =>
    choice({ id: `signatory-role.${role}`, type: "radio", name: "signatory-role", value: role, label: roleName(role), checked: i === 0 }),
  );
  const grant = button({
    kind: "action",
    id: "signatory-grant",
    label: t.label("onboarding.signatory.grant"),
    variant: primary ? "primary" : "secondary",
    onFailure: failed,
    onPress: async () => {
      hush(alert);
      const typed = other.control.value.trim();
      const account = typed !== "" ? typed : pick.control.value;
      if (!/^(0|[1-9][0-9]{0,38})$/.test(account)) {
        warn(alert, t.label("onboarding.signatory.account_invalid"));
        return;
      }
      if (admins.some((a) => a.current && a.account === account)) {
        warn(alert, t.label("onboarding.refusal.SoD-07"), "SoD-07");
        return;
      }
      const role = SIGNATORY_ROLES.find((_, i) => roleChoices[i]?.control.checked === true) ?? null;
      if (role === null) {
        warn(alert, t.label("onboarding.signatory.role_missing"));
        return;
      }
      const o = await call("tenant.grant_signatory", [], { account, role }, anyObject);
      if (explain(alert, o)) return;
      other.control.value = "";
      status.textContent = t.label("onboarding.signatory.granted", { role: roleName(role), who: adminLabel(account, admins) });
      await reload();
    },
  });
  return section({
    id: "signatories",
    titleId: "signatories-title",
    level: 3,
    title: t.label("onboarding.signatory.title"),
    body: [
      h("p", {}, [t.label("onboarding.signatory.intro")]),
      ...groups,
      missing === null ? h("p", { "data-complete": "true" }, [t.label("onboarding.signatory.complete")]) : h("p", { id: "signatory-missing" }, [missing]),
      h("h4", {}, [t.label("onboarding.signatory.grant_title")]),
      h("p", {}, [t.label("onboarding.signatory.grant_intro")]),
      pick.root,
      other.root,
      h("fieldset", { class: "fstp-group" }, [h("legend", {}, [t.label("onboarding.signatory.role")]), ...roleChoices.map((c) => c.root)]),
      grant,
      status,
    ],
  });
}

/** The words of an activation state. */
/**
 * The activation state in words, naming the requester and the approver by
 * display name, "You" for the signed-in admin, else the first and the
 * second administrator (R-NF-04). `done` drops the "is active" opening
 * where a heading already says so.
 */
export function stateText(v: ActivationView, admins: readonly AdminRow[], names: Names, done = false): Label {
  switch (v.state) {
    case "not_requested":
      return t.label("onboarding.activation.not_requested");
    case "requested":
      return t.label("onboarding.activation.requested", { requester: personName(v.requestedBy, admins, names, "first_admin", true) });
    case "active":
      return t.label(done ? "onboarding.activation.active_by" : "onboarding.activation.active", {
        requester: personName(v.requestedBy, admins, names, "first_admin", true),
        approver: personName(v.approvedBy, admins, names, "second_admin", false),
      });
  }
}

/**
 * The activation section of the summary: the state, the holders still
 * missing, and the action the state allows. Before a request any tenant
 * admin requests activation. While a request is open, a tenant admin
 * other than its requester approves it (SoD-18). `reload` draws the page
 * again after a change.
 */
export function activationSection(
  alert: HTMLElement,
  admins: readonly AdminRow[],
  view: ActivationView,
  rows: readonly SignatoryRow[],
  ready: boolean,
  reload: () => Promise<void>,
  names: Names = new Map(),
): HTMLElement {
  const status = h("p", { id: "activation-outcome", role: "status", class: "fstp-status" });
  const failed = (): void => {
    report(alert, { kind: "failed", reason: "network" });
  };
  const parts: HTMLElement[] = [
    h("p", { id: "activation-state", "data-state": view.state }, [stateText(view, admins, names)]),
  ];
  const missing = missingText(rows);
  if (missing !== null && view.state !== "active") parts.push(h("p", { id: "activation-missing" }, [missing]));
  if (view.state === "not_requested") {
    const mayRequest = view.completed && ready && missing === null;
    parts.push(button({
      kind: "action",
      id: "activation-request",
      label: t.label("onboarding.activation.request"),
      variant: mayRequest ? "primary" : "secondary",
      disabled: !mayRequest,
      onFailure: failed,
      onPress: async () => {
        hush(alert);
        const o = await call("tenant.request_activation", [], {}, anyObject);
        if (explain(alert, o)) return;
        status.setAttribute("data-outcome", "requested");
        status.textContent = t.label("onboarding.activation.request_sent");
        await reload();
      },
    }));
  }
  const request = view.request;
  if (view.state === "requested" && request !== null) {
    const mayApprove = ready && missing === null && !admins.some((a) => a.current && a.account === view.requestedBy);
    parts.push(button({
      kind: "action",
      id: "activation-approve",
      label: t.label("onboarding.activation.approve"),
      variant: mayApprove ? "primary" : "secondary",
      disabled: !mayApprove,
      onFailure: failed,
      onPress: async () => {
        hush(alert);
        const o = await call("tenant.approve_activation", [], { request }, anyObject);
        if (explain(alert, o)) return;
        status.setAttribute("data-outcome", "active");
        status.textContent = t.label("onboarding.activation.approved");
        await reload();
      },
    }));
  }
  parts.push(status);
  return section({ id: "activation", titleId: "activation-title", title: t.label("onboarding.activation.title"), body: parts });
}
