// The funder profile panel of the funder reports page (M9 finish;
// R-RP-01, I-44, I-69; M9 design section 2.2 `programme.funder_profile.view`).
//
// The panel names the funder profile the programme pins through P-53, its
// version and file hash, the outputs it defines and its funder visibility
// elements. A P-53 that names no shipped profile is said in words. A read
// the cell refuses leaves the panel with one line and the page unchanged.

import { dayWords, nameWords } from "../ui/format.js";
import { h, type Child } from "../core/dom.js";
import type { I18n, Label } from "../core/i18n.js";
import { section } from "../ui/layout.js";
import { factRows } from "../ui/list.js";
import { readOp, type PageEnv } from "../reviewer/kit.js";

/** The output kinds a profile may define (`fstp_report_core::ReportKind`). */
const KINDS = ["call_publication_record", "open_call_package", "periodic_reporting_data", "audit_file", "deliverable_draft"] as const;

/** A pinned funder profile. */
export interface FunderProfile {
  readonly id: string;
  readonly version: string;
  readonly digest: string;
  readonly outputs: readonly string[];
  readonly visibility: readonly string[];
}

/** One reporting period of P-57: instants in UTC microseconds, as decimals. */
export interface ReportingPeriod {
  readonly period: string;
  readonly start: string;
  readonly end: string;
  readonly deadline: string;
}

/** The reply of `programme.funder_profile.view`. */
export interface FunderProfileView {
  readonly programme: string;
  readonly profile: FunderProfile | null;
  /** The reporting periods of P-57 (Daniel, 2026-11-15 late). */
  readonly periods: readonly ReportingPeriod[];
}

const DECIMAL = /^(0|[1-9][0-9]{0,18})$/;

function period(v: unknown): ReportingPeriod | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    return null;
  }
  const o = v as Readonly<Record<string, unknown>>;
  const { period: p, start, end, deadline } = o;
  if (
    Object.keys(o).length === 4 &&
    typeof p === "string" &&
    typeof start === "string" &&
    typeof end === "string" &&
    typeof deadline === "string" &&
    [p, start, end, deadline].every((x) => DECIMAL.test(x))
  ) {
    return { period: p, start, end, deadline };
  }
  return null;
}

/** The UTC date `YYYY-MM-DD` of the last day before the instant `micros`: the end date of a period or a deadline. */
export function lastDay(micros: string): string {
  const ms = Number(BigInt(micros) / 1000n) - 86_400_000;
  return new Date(ms).toISOString().slice(0, 10);
}

function strings(v: unknown): string[] | null {
  return Array.isArray(v) && (v as unknown[]).every((x) => typeof x === "string") ? (v as string[]) : null;
}

/** Reads the reply, or null for any other shape. */
export function decodeFunderProfile(v: unknown): FunderProfileView | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    return null;
  }
  const o = v as Readonly<Record<string, unknown>>;
  const programme = o["programme"];
  if (typeof programme !== "string" || !/^(0|[1-9][0-9]{0,38})$/.test(programme)) {
    return null;
  }
  const raw = o["reporting_periods"];
  if (!Array.isArray(raw)) {
    return null;
  }
  const read = (raw as unknown[]).map(period);
  const periods: ReportingPeriod[] = [];
  for (const r of read) {
    if (r === null) {
      return null;
    }
    periods.push(r);
  }
  const p = o["profile"];
  if (p === null) {
    return { programme, profile: null, periods };
  }
  if (typeof p !== "object" || p === undefined || Array.isArray(p)) {
    return null;
  }
  const r = p as Readonly<Record<string, unknown>>;
  const outputs = strings(r["outputs"]);
  const visibility = strings(r["visibility_elements"]);
  const { id, version, digest } = r;
  if (
    typeof id !== "string" ||
    typeof version !== "string" ||
    typeof digest !== "string" ||
    !/^[0-9a-f]{64}$/.test(digest) ||
    outputs === null ||
    !outputs.every((k) => (KINDS as readonly string[]).includes(k)) ||
    visibility === null
  ) {
    return null;
  }
  return { programme, profile: { id, version, digest, outputs, visibility }, periods };
}

/** The P-57 reporting periods of `v` as rows: each period's last day and its report deadline, or a line saying P-57 names none. */
function periodsBody(t: I18n, v: FunderProfileView): HTMLElement {
  if (v.periods.length === 0) {
    return h("p", { id: "ops-profile-periods-none" }, [t.label("ops.profile.periods_none")]);
  }
  return factRows({
    id: "ops-profile-periods",
    label: t.label("ops.profile.periods"),
    rows: v.periods.map((r) => ({
      data: { "data-period": r.period, "data-end": lastDay(r.end), "data-deadline": lastDay(r.deadline) },
      label: periodWords(t, r),
      value: [t.label("ops.profile.period_due", { day: dayWords(lastDay(r.deadline)) ?? lastDay(r.deadline) })],
    })),
  });
}

/** A reporting period in words: its number and its last day, such as "Period 1, to 30 June 2027". */
export function periodWords(t: I18n, r: ReportingPeriod): string {
  return t.label("ops.profile.period_name", { n: r.period, end: dayWords(lastDay(r.end)) ?? lastDay(r.end) });
}

/** The words of a funder profile id: a shipped profile by its name, a tenant profile by its token in words. */
export function profileName(t: I18n, id: string): string {
  if (id === "horizon-europe") return t.label("ops.profile.name.horizon_europe");
  return nameWords(id.replace(/^tenant-/, "")) || id;
}

/** Each output of the profile: what it is for, and when it is due. */
function outputsBody(t: I18n, p: FunderProfile): HTMLElement {
  return factRows({
    id: "ops-profile-outputs",
    label: t.label("ops.profile.outputs"),
    rows: p.outputs.map((k) => ({
      data: { "data-kind": k },
      label: t.label(`ops.reports.kind.${k}`),
      value: [t.label(`ops.reports.purpose.${k}`)],
      detail: [t.label(k === "periodic_reporting_data" ? "ops.reports.due.periodic" : "ops.reports.due.call")],
    })),
  });
}

/** The panel's content for `v`. */
export function profileBody(t: I18n, v: FunderProfileView): Child[] {
  const p = v.profile;
  if (p === null) {
    return [h("p", { id: "ops-profile-none" }, [t.label("ops.profile.none")]), periodsBody(t, v)];
  }
  const out: Child[] = [
    // The file hash stays in `data-digest` for a person who checks the file; the text names the profile.
    h("p", { id: "ops-profile-pinned", "data-profile": p.id, "data-version": p.version, "data-digest": p.digest }, [
      t.label("ops.profile.pinned", { name: profileName(t, p.id), version: p.version }),
    ]),
    outputsBody(t, p),
    h("h3", {}, [t.label("ops.profile.periods")]),
    periodsBody(t, v),
  ];
  if (p.visibility.length > 0) {
    out.push(h("p", { id: "ops-profile-visibility" }, [t.label("ops.profile.visibility", { keys: p.visibility.map((k) => (nameWords(k) || k).toLowerCase()).join(", ") })]));
  }
  return out;
}

/** The profile panel of a programme and the profile it read, null when the read failed. */
export interface ProfilePanel {
  readonly root: HTMLElement;
  readonly view: FunderProfileView | null;
}

/** The panel of `programme`: a section headed `heading` that fills once the read answers. */
export async function profilePanel(env: PageEnv, t: I18n, programme: string, heading: Label = t.label("ops.profile.heading")): Promise<ProfilePanel> {
  const r = await readOp(env, "programme.funder_profile.view", { programme }, (x): x is FunderProfileView => decodeFunderProfile(x) !== null);
  const v = r.ok ? decodeFunderProfile(r.data) : null;
  const body: Child[] = v === null ? [h("p", { id: "ops-profile-unread" }, [t.label("ops.profile.unread")])] : profileBody(t, v);
  return { root: section({ id: "ops-profile", title: heading, body }), view: v };
}
