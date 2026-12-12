// One call (`calls.get`) with its Guide link and the button that starts
// a proposal (`proposal.create`). Journey J4, the Guide's "Call at a
// glance", ADR-006 and R-LA-08.
//
// Amounts are the cell's ADR-006 texts, shown byte for byte. The browser
// computes no money (design section 3.9). The deadline is a `time`
// element with the RFC 3339 instant, shown in the call's own zone with
// the zone's name.

import { moneyWords } from "../ui/format.js";
import { call } from "../applicant/client.js";
import { APP, type Frame, approved, frame, instantTime, run, showFailure, t } from "../applicant/ui.js";
import { CALL_AMOUNT_KINDS, type CallDetail, decodeCall, decodeCreated } from "../applicant/wire.js";
import { h } from "../core/dom.js";
import { navigate } from "../core/router.js";
import type { MyRoles, RoleName } from "../home/model.js";
import { myRoles } from "../home/session.js";
import { button, buttonGroup } from "../ui/button.js";
import { banner } from "../ui/feedback.js";
import { section } from "../ui/layout.js";
import { type KeyFact, keyFacts } from "../ui/list.js";

/** The call's key facts as rows: its deadline in the call's zone, then each amount it sets, in euros. */
export function glance(c: CallDetail): HTMLElement {
  const rows: KeyFact[] = [
    { id: "call-deadline", label: t("call.deadline"), value: [instantTime(c.deadline, c.zone), " ", t("call.zone", { zone: c.zone })] },
  ];
  for (const k of CALL_AMOUNT_KINDS) {
    const a = c.amounts[k];
    if (a !== undefined) {
      rows.push({ label: t(`call.amount.${k}`), value: [moneyWords(a) ?? t("call.amount.value", { amount: a, currency: c.currency })] });
    }
  }
  return keyFacts({ id: "call-amounts", rows });
}

function disclosure(): HTMLElement {
  return section({ id: "call-ai-disclosure", titleId: "call-ai-heading", title: t("call.ai.heading"), body: [h("p", {}, [approved("call.ai.text")])] });
}

/** The quiet link to the call's Guide for Applicants. */
function guideLink(c: CallDetail): HTMLElement {
  return h("p", {}, [h("a", { id: "call-guide-link", href: APP.guide(c.call) }, [t("call.guide_link")])]);
}

/** The roles of a Receiving binding, the only roles besides none that may start a proposal. */
const RECEIVING: ReadonlySet<RoleName> = new Set<RoleName>(["applicant", "applicant_team_member", "guardian"]);

/** What the call page offers the caller: start a proposal, open their own, or nothing. */
export type StartOffer =
  | { readonly kind: "start" }
  | { readonly kind: "open"; readonly proposal: string }
  | { readonly kind: "none" };

/**
 * What the page of open call `call` offers, from the caller's roles
 * (`me.roles`, read once per page by the shell). A caller with a
 * proposal in this call opens it instead of starting another. The cell
 * lets only a person with no binding or a Receiving one start a
 * proposal (registry NEW_APPLICANT, SoD-03), so staff and tenant-wide
 * roles are offered nothing. Unknown roles (null) offer the button, and
 * the cell refuses what it must.
 */
export function startOffer(roles: MyRoles | null, call: string): StartOffer {
  if (roles === null) return { kind: "start" };
  const own = roles.roles.find((b) => RECEIVING.has(b.role) && b.proposal !== null && b.calls.includes(call));
  if (own !== undefined && own.proposal !== null) return { kind: "open", proposal: own.proposal };
  const staff = roles.tenantAdmin || roles.signatories.length > 0 || roles.roles.some((b) => !RECEIVING.has(b.role));
  return staff ? { kind: "none" } : { kind: "start" };
}

async function start(f: Frame, c: CallDetail, b: HTMLButtonElement): Promise<void> {
  f.alerts.clear();
  b.disabled = true;
  // The minor flag never comes from the applicant (state-machine NOTE 14),
  // so the new draft carries no member.
  const r = await call("proposal.create", { call: c.call }, {}, decodeCreated);
  if (!r.ok) {
    b.disabled = false;
    showFailure(f, r.failure);
    return;
  }
  navigate(APP.workspace(r.value));
}

/** The one primary action for `offer`: Apply, Continue your application, or none. */
function offerAction(f: Frame, c: CallDetail, offer: StartOffer): HTMLElement | null {
  switch (offer.kind) {
    case "start": {
      const b = button({ kind: "plain", id: "proposal-start", label: t("call.start"), variant: "primary" });
      b.addEventListener("click", () => {
        run(f, () => start(f, c, b));
      });
      return b;
    }
    case "open":
      return button({ kind: "link", id: "proposal-open", href: APP.proposal(offer.proposal), label: t("call.open_own"), variant: "primary" });
    case "none":
      return null;
    default: {
      const never: never = offer;
      throw new Error(`unknown offer ${String(never)}`);
    }
  }
}

/** Mounts the page of call `id`. */
export function mountCall(id: string): void {
  const f = frame(t("call.title"));
  f.heading.setAttribute("id", "call-title");
  run(f, async () => {
    const r = await call("calls.get", { call: id }, undefined, decodeCall);
    if (!r.ok) {
      showFailure(f, r.failure);
      return;
    }
    const c = r.value;
    const title = c.title === "" ? t("calls.untitled", { id: c.call }) : c.title;
    f.heading.textContent = title;
    document.title = t("app.document_title", { page: title });
    // One heading, the key facts, the one action, then the disclosure and the quiet Guide link.
    const parts: HTMLElement[] = [];
    if (!c.open) {
      parts.push(banner({ id: "call-closed", tone: "neutral", body: [h("p", {}, [t("call.closed")])] }));
    }
    parts.push(glance(c));
    if (c.open) {
      const a = await myRoles();
      const action = offerAction(f, c, startOffer(a.kind === "roles" ? a.roles : null, c.call));
      if (action !== null) parts.push(buttonGroup({ id: "call-actions", buttons: [action] }));
    }
    parts.push(disclosure(), guideLink(c));
    f.main.append(...parts);
  });
}
