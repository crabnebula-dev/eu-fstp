// The tenant admins' System page, `/app/admin/system` (ADR-028 record of
// lane L20; Daniel, 2026-11-21: the platform must be runnable by one
// technical and one non-technical person, and anything the second needs
// is on a web page).
//
// - It reads `tenant.system`: the cell clock, the vault, outgoing mail and
//   the host status file that `fstp-admin` writes. The page gate admits a
//   tenant admin only, by the same read (SA-09, `fstp_access::PAGES`).
// - It reads `tenant.list_admins` for each admin with "checked" or not,
//   and links to the onboarding checklist of lane L18 rather than repeat
//   it.
// - Each row is green, amber, red or unknown, as a badge with a glyph and
//   a word, so colour is never the only cue (R-NF-03). A row that is not
//   green says who acts and what to tell them.
//
// - ADR-012 record of lane m10/declared-restore: each audit log finding,
//   a window a declared restore lost or a possible deletion, has a red
//   light and an Acknowledge button (`tenant.acknowledge_finding`). An
//   acknowledged finding stays listed with a green light, and an open
//   one makes the whole page red.
//
// No name, address or account number is shown: handles only (I-27).

import { h, type Child } from "../../core/dom.js";
import type { I18n, Label } from "../../core/i18n.js";
import type { RouteDef } from "../../core/router.js";
import { act, anyObject } from "../../grant/kit.js";
import { readAdmins, type AdminRow } from "../../onboarding/model.js";
import { frame, pageI18n, readOp, type Frame, type JudgingPage, type PageEnv } from "../../reviewer/kit.js";
import { SYSTEM_LABELS } from "./messages.en.js";
import { banner, emptyState } from "../../ui/feedback.js";
import { button, buttonGroup } from "../../ui/button.js";
import { section } from "../../ui/layout.js";
import { type FactRow, factRows, linkRows } from "../../ui/list.js";
import type { Tone } from "../../ui/types.js";
import {
  acknowledgeBody,
  decodeSystem,
  hostNext,
  openFindings,
  overall,
  rows,
  type Finding,
  type Light,
  type Row,
  type SystemReply,
} from "./model.js";

/** The paths of the page. */
export const SYSTEM_PATHS = Object.freeze({
  system: "/app/admin/system",
  checklist: "/app/admin/onboarding/summary",
  home: "/app/",
});

/** The tone of a light: green is a success, amber a warning, red an error. */
export function lightTone(l: Light): Tone {
  switch (l) {
    case "green":
      return "success";
    case "amber":
      return "warning";
    case "red":
      return "error";
    case "unknown":
      return "neutral";
    default: {
      const never: never = l;
      throw new Error(`unknown light ${String(never)}`);
    }
  }
}

function labels(env: PageEnv): I18n {
  return pageI18n(env, SYSTEM_LABELS);
}

const isReply = (v: unknown): v is unknown => decodeSystem(v) !== null;
const isAdmins = (v: unknown): v is unknown => readAdmins(v) !== null;

/** The sentence of a row, with an age in words where it has one. */
function sentence(t: I18n, r: Row): Label {
  const params: Record<string, string> = { ...r.params };
  const unit = params["unit"];
  if (unit !== undefined && params["age"] !== undefined) {
    params["age"] = t.label(unit, { n: params["age"] });
    delete params["unit"];
  }
  return t.label(r.text, params);
}

/** One part as a fact row: its name and light, its sentence, then who acts and what to tell them. */
function partRow(t: I18n, r: Row): FactRow {
  const detail: Child[] = [];
  if (r.actor !== null) {
    detail.push(h("span", { class: "system-actor", "data-actor": r.actor }, [t.label(`system.actor.${r.actor}`)]));
    if (r.tell !== null) detail.push(" ", h("q", {}, [t.label(r.tell)]));
  }
  return {
    data: { "data-row": r.id, "data-light": r.light },
    label: t.label(`system.name.${r.id}`),
    badge: { tone: lightTone(r.light), text: t.label(`system.light.${r.light}`), data: { "data-light": r.light } },
    value: [sentence(t, r)],
    detail,
  };
}

function partSection(id: string, heading: Label, t: I18n, rs: readonly Row[]): HTMLElement {
  return section({ id, title: heading, body: [factRows({ id: `${id}-rows`, label: heading, rows: rs.map((r) => partRow(t, r)) })] });
}

/** The admins, each with whether the host admin checked their identity, and the link to the checklist. */
function adminsSection(t: I18n, admins: readonly AdminRow[] | null): HTMLElement {
  const heading = t.label("system.admins.heading");
  const body: Child[] = [h("p", {}, [t.label("system.admins.intro")])];
  if (admins === null) {
    body.push(h("p", { id: "system-admins-unavailable" }, [t.label("system.admins.unavailable")]));
  } else if (admins.length === 0) {
    body.push(emptyState({ icon: "users", title: t.label("system.admins.none_title"), text: t.label("system.admins.none"), attrs: { id: "system-admins-none" } }));
  } else {
    body.push(
      factRows({
        id: "system-admins",
        label: heading,
        rows: admins.map((a) => ({
          data: { "data-verified": a.verified ? "true" : "false" },
          label: a.handle,
          badge: { tone: a.verified ? "success" : "warning", text: t.label(a.verified ? "system.admins.checked" : "system.admins.unchecked") },
        })),
      }),
    );
  }
  body.push(linkRows([{ href: SYSTEM_PATHS.checklist, text: t.label("system.admins.checklist") }]));
  return section({ id: "system-admins-section", title: heading, body });
}

/** One finding as a fact row: open or acknowledged, its sentence, and Acknowledge while it is open. */
function findingRow(t: I18n, f: Finding, acknowledge: ((id: string) => void) | null): FactRow {
  const open = f.acknowledgedAt === null;
  const actions: HTMLElement[] = [];
  if (open) {
    actions.push(
      acknowledge === null
        ? button({ kind: "plain", variant: "secondary", size: "small", disabled: true, label: t.label("system.findings.acknowledge"), data: { "data-finding": f.id } })
        : button({
            kind: "action",
            variant: "secondary",
            size: "small",
            label: t.label("system.findings.acknowledge"),
            data: { "data-finding": f.id },
            onPress: () => acknowledge(f.id),
            onFailure: () => undefined,
          }),
    );
  }
  return {
    data: { "data-finding": f.id, "data-kind": f.kind, "data-open": open ? "true" : "false" },
    label: t.label(`system.findings.chain.${f.chain}`),
    badge: { tone: open ? "error" : "success", text: t.label(open ? "system.findings.open" : "system.findings.acknowledged"), data: { "data-light": open ? "red" : "green" } },
    // A possible deletion names one entry, so its sentence has no `to`.
    value: [t.label(`system.findings.${f.kind}.${f.chain}`, f.kind === "lost_in_restore" ? { from: f.from.toString(), to: f.to.toString() } : { from: f.from.toString() })],
    actions,
  };
}

/** The audit log findings, when there are any (ADR-012 record of lane m10/declared-restore). */
function findingsSection(t: I18n, r: SystemReply, acknowledge: ((id: string) => void) | null): HTMLElement | null {
  if (r.findings.length === 0) return null;
  const heading = t.label("system.findings.heading");
  return section({ id: "system-findings", title: heading, body: [
    h("p", {}, [t.label("system.findings.intro")]),
    factRows({ id: "system-findings-rows", label: heading, rows: r.findings.map((f) => findingRow(t, f, acknowledge)) }),
  ] });
}

/** The page body of one reply. `acknowledge` sends the acknowledgement of a finding; null renders the buttons disabled. */
export function systemBody(
  t: I18n,
  r: SystemReply,
  admins: readonly AdminRow[] | null,
  acknowledge: ((id: string) => void) | null = null,
): Child[] {
  const all = rows(r);
  const top = all.filter((x) => ["report", "cell", "vault", "services", "edge", "mail"].includes(x.id));
  const care = all.filter((x) => ["backups", "archive", "witness", "drill", "keys", "snapshots", "certificates"].includes(x.id));
  // An open finding needs a tenant admin now (I-24, design risk R9).
  const light: Light = openFindings(r).length > 0 ? "red" : overall(all);
  const out: Child[] = [
    banner({ id: "system-overall", data: { "data-light": light }, tone: lightTone(light), body: [h("p", {}, [t.label(`system.overall.${light}`)])] }),
  ];
  const findings = findingsSection(t, r, acknowledge);
  if (findings !== null) out.push(findings);
  const next = hostNext(r);
  if (next !== null) {
    out.push(
      section({ id: "system-next", title: t.label("system.next.heading"), body: [
        h("p", { id: "system-next-text", "data-actor": next.actor }, [t.label(next.text)]),
      ] }),
    );
  }
  out.push(
    partSection("system-parts", t.label("system.parts.heading"), t, top),
    partSection("system-care", t.label("system.backups.heading"), t, care),
    adminsSection(t, admins),
  );
  return out;
}

async function mountSystem(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f: Frame = frame(env, t, t.label("system.title"));
  const refresh = button({
    kind: "action",
    id: "system-refresh",
    variant: "secondary",
    label: t.label("system.refresh"),
    onPress: async () => {
      await load();
      f.status(t.label("system.checked"));
    },
    onFailure: f.failed,
  });
  const load = async (): Promise<void> => {
    const r = await readOp(env, "tenant.system", {}, isReply);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([]);
      return;
    }
    const data = decodeSystem(r.data);
    if (data === null) {
      f.problem({ kind: "failed", reason: "invalid_response" });
      return;
    }
    const a = await readOp(env, "tenant.list_admins", {}, isAdmins);
    const admins = a.ok ? readAdmins(a.data) : null;
    const acknowledge = (id: string): void => {
      void (async () => {
        const done = await act(env, "tenant.acknowledge_finding", {}, acknowledgeBody(id), anyObject);
        if (!done.ok) {
          f.problem(done.problem);
          return;
        }
        await load();
        f.status(t.label("system.findings.done"));
      })();
    };
    f.clearAlert();
    f.show([...systemBody(t, data, admins, acknowledge), buttonGroup({ buttons: [refresh] })]);
  };
  await load();
}

const route = (name: string, pattern: string): RouteDef => ({ name, pattern, segments: {} });

/** The System page. */
export const SYSTEM_PAGES: readonly JudgingPage[] = [
  { route: route("admin.system", SYSTEM_PATHS.system), mount: (env) => mountSystem(env) },
];

/** Mounts the System page for `path`. False, and nothing rendered, for any other path. */
export async function mountSystemPage(env: PageEnv, path: string): Promise<boolean> {
  const p = path.endsWith("/") && path.length > 1 ? path.slice(0, -1) : path;
  const page = SYSTEM_PAGES.find((x) => x.route.pattern === p);
  if (page === undefined) {
    return false;
  }
  await page.mount(env, {});
  return true;
}
