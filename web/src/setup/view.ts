// The DOM builders of the set-up wizard and the set-up progress page
// (`docs/design/11-programme-setup-wizard.md` sections 2, 6, 8 and 11).
//
// - The stage bar is the kit stepper, a `nav` named "Set-up stages" with
//   an ordered list on one line, and "Stage n of 7" with a bar on narrow
//   screens. The current item has `aria-current="step"`. Each item says
//   its status in words. Done stages link back. Upcoming stages are not
//   links.
// - The summary panel is an `aside` named "Your set-up so far", so a
//   screen reader can jump to it: one line per stage, Change on the right.
// - The live checks are a polite live region. Each badge carries its word,
//   so colour is never the only signal.
// - Every value of a reply is shown as text, never as markup.

import { ruleHelp } from "../ui/help.js";
import { h } from "../core/dom.js";
import type { Label } from "../core/i18n.js";
import { fieldLabel, optionLabel } from "../creator/editor.js";
import { fieldOf } from "../creator/fields.js";
import { draftValue, programmeName, type Draft } from "../creator/model.js";
import { roleLabel } from "../people/i18n.js";
import type { InvitationRow } from "../people/model.js";
import { t } from "./i18n.js";
import { link } from "../creator/pages/common.js";
import { badge, banner, emptyRow, emptyState } from "../ui/feedback.js";
import { moneyWords } from "../ui/format.js";
import { stepper } from "../ui/kit.js";
import { resourceItem } from "../ui/list.js";
import type { Tone } from "../ui/types.js";
import {
  STAGES,
  SETUP_PATHS,
  doneCount,
  endDate,
  startDate,
  statusRow,
  teamByGroup,
  teamStatus,
  type Milestone,
  type SodLine,
  type StageId,
  type StageState,
  type StatusCell,
} from "./model.js";

/** The name of stage `id`. */
export function stageName(id: StageId): Label {
  return t.label(`setup.stage.${id}`);
}

/** "2. Programme". */
export function numberedName(id: StageId): Label {
  const s = STAGES.find((x) => x.id === id);
  return t.label("setup.stage.numbered", { n: String(s?.number ?? 0), name: stageName(id) });
}

/** The path of stage `id` of programme `p`, or null for the start, which a draft never returns to. */
function stagePath(p: string | null, id: StageId): string | null {
  return p === null || id === "start" ? null : SETUP_PATHS.stage(p, id);
}

/**
 * The stage bar `nav#setup-stages`, the kit stepper on one line: one
 * `li[data-stage]` per stage with its condition and its short name.
 * Done stages other than the current one link back.
 */
export function stageBar(p: string | null, states: readonly StageState[], current: StageId): HTMLElement {
  const items = states.map((s) => {
    const isCurrent = s.id === current;
    const path = stagePath(p, s.id);
    const href = s.condition === "done" && !isCurrent ? path : null;
    const attrs: Record<string, string> = { "data-stage": s.id, "data-condition": s.condition };
    if (isCurrent) attrs["aria-current"] = "step";
    return {
      key: s.id,
      name: t.label(`setup.stage.short.${s.id}`),
      status: isCurrent ? t.label("setup.stage.current") : s.condition === "done" ? t.label("setup.stage.done") : t.label("setup.stage.upcoming"),
      state: s.condition === "done" && !isCurrent ? "done" as const : isCurrent ? "todo" as const : "locked" as const,
      href,
      current: isCurrent,
      attrs,
    };
  });
  const at = STAGES.find((x) => x.id === current);
  const n = at?.number ?? 1;
  return stepper(items, {
    id: "setup-stages",
    label: t.label("setup.stages.nav"),
    layout: "bar",
    compact: { done: n, total: STAGES.length, text: t.label("setup.stage.of", { n: String(n), total: String(STAGES.length), name: stageName(current) }) },
  });
}

/**
 * `text` cut to at most `max` characters at a word boundary, with an
 * ellipsis when it was cut. A first word longer than `max` is cut where
 * it must be.
 */
export function wordCut(text: string, max: number): string {
  const one = text.replace(/\s+/g, " ").trim();
  if (one.length <= max) return one;
  const room = one.slice(0, max);
  const space = room.lastIndexOf(" ");
  const kept = (space > 0 ? room.slice(0, space) : room.slice(0, max - 1)).replace(/[\s,;:.\-]+$/, "");
  return `${kept}…`;
}

/**
 * A draft value in words for the summary, with the creator's own words
 * for its options: an amount in euros, an option by its name, a list by
 * its count, long text cut at a word. Never a raw token.
 */
export function shortValue(v: unknown, key: string | null = null): Label {
  if (v === null || v === undefined) return t.label("setup.summary.value.unset");
  const shape = key === null ? null : (fieldOf(key)?.shape ?? null);
  if (shape?.t === "amount") return (moneyWords(v) ?? t.label("setup.summary.value.set")) as Label;
  if (typeof v === "string" && (shape?.t === "enum" || shape?.t === "usual")) return optionLabel(v);
  const o = typeof v === "object" && !Array.isArray(v) ? (v as Readonly<Record<string, unknown>>) : null;
  if (key === "evaluation.p01_criteria" && Array.isArray(o?.["criteria"])) {
    return t.label("setup.summary.value.criteria", { n: String((o["criteria"] as unknown[]).length) });
  }
  if (key === "comms.p31_reminder_offsets" && Array.isArray(o?.["offsets_days"])) {
    return t.label("setup.summary.value.reminders", { n: String((o["offsets_days"] as unknown[]).length) });
  }
  if (key === "contract.p29_instrument" && typeof o?.["instrument"] === "string") return optionLabel(o["instrument"]);
  if (typeof v === "string") return wordCut(v, 48) as Label;
  if (typeof v === "number") return String(v) as Label;
  if (typeof v === "boolean") return v ? t.label("setup.summary.value.yes") : t.label("setup.summary.value.no");
  if (Array.isArray(v)) return t.label("setup.summary.value.list", { n: String(v.length) });
  return t.label("setup.summary.value.set");
}

/** The draft fields each stage's summary names. */
const SUMMARY_FIELDS: Readonly<Record<string, readonly string[]>> = {
  programme: ["identity.name", "funder.p56_fstp_budget", "identity.p25_language"],
  applicants: ["eligibility.persons_supported", "eligibility.minors", "funding.p55_activity_types"],
  evaluation: ["evaluation.p01_criteria", "evaluation.p03_reviewers", "money.p05_recipient_cap", "contract.p29_instrument"],
  communications: ["comms.p31_reminder_offsets", "comms.contact"],
};

/** What the summary panel reads. */
export interface SummaryFacts {
  readonly programme: string | null;
  readonly draft: Draft | null;
  readonly team: readonly InvitationRow[] | null;
}

/**
 * The summary panel `aside#setup-summary`, "Your set-up so far": one row
 * per stage with its name, one line of what it holds, and Change on the
 * right for a done stage.
 */
export function summaryPanel(states: readonly StageState[], facts: SummaryFacts, current: StageId): HTMLElement {
  const p = facts.programme;
  const rows = states.map((s) => {
    const path = stagePath(p, s.id);
    const change =
      s.condition === "done" && path !== null && s.id !== current
        ? [link(path, t.label("setup.summary.change"), { "aria-label": t.label("setup.summary.change_named", { stage: stageName(s.id) }) })]
        : [];
    return resourceItem({
      data: { "data-summary": s.id, "data-condition": s.condition },
      title: stageName(s.id),
      meta: [summaryLine(s, facts)],
      actions: change,
    });
  });
  return h("aside", { id: "setup-summary", class: "summary", "aria-labelledby": "setup-summary-title" }, [
    h("h2", { id: "setup-summary-title" }, [t.label("setup.summary.title")]),
    h("p", { class: "text-sm" }, [t.label("setup.summary.count", { done: String(doneCount(states)) })]),
    h("ul", { class: "ui-rows" }, rows),
  ]);
}

/** One line of what stage `s` holds, or "Not yet set". */
export function summaryLine(s: StageState, facts: SummaryFacts): string {
  const rows = summaryRows(s, facts);
  if (rows.length === 0) return t.label("setup.summary.not_set");
  // A value that does not say what it is, such as "Set", "2 entries" or
  // an amount, keeps its field name in front of it.
  const vague = new Set<string>([t.label("setup.summary.value.set"), t.label("setup.summary.value.yes"), t.label("setup.summary.value.no")]);
  return rows.map(([k, v]) => (vague.has(v) || /^[0-9€]/.test(v) ? `${k}: ${v}` : v)).join(" · ");
}

/** The key values of one stage, or "Not yet set". */
export function summaryBody(s: StageState, facts: SummaryFacts): HTMLElement {
  const rows = summaryRows(s, facts);
  return rows.length === 0
    ? h("p", { class: "not-set" }, [t.label("setup.summary.not_set")])
    : h("dl", { class: "facts" }, rows.flatMap(([k, v]) => [h("dt", {}, [k]), h("dd", {}, [v])]));
}

/** The label and value pairs of one stage in the summary. */
function summaryRows(s: StageState, f: SummaryFacts): [Label, string][] {
  const d = f.draft;
  if (s.id === "start") {
    if (f.programme === null) return [];
    const pms = (f.team ?? []).filter((r) => r.role === "programme_manager").map((r) => r.email);
    return [
      [t.label("setup.summary.programme"), programmeName(d) ?? t.label("setup.summary.untitled")],
      [t.label("setup.summary.profile"), t.label("setup.summary.profile_value")],
      [t.label("setup.summary.managers"), pms.length === 0 ? t.label("setup.summary.managers_none") : pms.join(", ")],
    ];
  }
  if (d === null) return [];
  if (s.id === "team") {
    const team = f.team ?? [];
    if (team.length === 0) return [];
    const granted = team.filter((r) => r.state === "granted").length;
    return [[t.label("setup.summary.people"), t.label("setup.summary.people_value", { people: String(team.length), granted: String(granted) })]];
  }
  if (s.id === "review") {
    const v = d.status === "active" ? "active" : d.activationRequested ? "requested" : "draft";
    return [[t.label("setup.summary.activation"), t.label(`setup.summary.activation.${v}`)]];
  }
  if (s.condition !== "done") return [];
  return (SUMMARY_FIELDS[s.id] ?? []).map((k) => [fieldLabel(k), shortValue(draftValue(d, k), k)]);
}

/**
 * The review page's list of the stages, `ul#setup-review-rows`: one row
 * per stage with its name, its key values in words and Change. It takes
 * the place of the summary panel on that page.
 */
export function reviewRows(states: readonly StageState[], facts: SummaryFacts): HTMLElement {
  const p = facts.programme;
  const rows = states
    .filter((s) => s.id !== "start" && s.id !== "review")
    .map((s) => {
      const path = stagePath(p, s.id);
      return resourceItem({
        data: { "data-review-card": s.id, "data-condition": s.condition },
        title: stageName(s.id),
        meta: [summaryLine(s, facts)],
        actions: path === null ? [] : [link(path, t.label("setup.summary.change"), { "aria-label": t.label("setup.summary.change_named", { stage: stageName(s.id) }) })],
      });
    });
  return h("ul", { id: "setup-review-rows", class: "ui-rows review-rows", "aria-labelledby": "setup-review-rows-title" }, rows);
}

/** The wizard layout: the stage section beside the summary panel. */
export function wizardLayout(stage: HTMLElement, summary: HTMLElement): HTMLElement {
  return h("div", { class: "wizard" }, [stage, summary]);
}

/**
 * The I-67 notice on who approves activation. With `approvers`, the count
 * of tenant admins outside the builders that `creator.get_draft` gives, it
 * says how many remain. The count names nobody (R-CF-03).
 */
export function approverNotice(approvers: number | null = null): HTMLElement {
  const parts: (HTMLElement | string)[] = [h("strong", {}, [t.label("setup.approver.title")]), " ", t.label("setup.approver.body")];
  if (approvers !== null) {
    const key = approvers === 0 ? "setup.approver.count.none" : approvers === 1 ? "setup.approver.count.one" : "setup.approver.count.many";
    parts.push(" ", h("span", { id: "setup-approver-count", "data-approvers": String(approvers) }, [approvers > 1 ? t.label(key, { count: String(approvers) }) : t.label(key)]));
  }
  return banner({ id: "setup-approver", tone: "info", body: parts });
}

/**
 * The place of the tenant admin override of I-67 (ADR-022). It is empty
 * and hidden when built. The pages fill it through `offerOverride` of
 * `creator/pages/approvals.ts` when the reader is a tenant admin who
 * built the programme and its activation is requested.
 */
export function approverOverrideSlot(): HTMLElement {
  return h("section", { id: "setup-approver-override", "data-slot": "i67-override", hidden: true });
}

// ---------------------------------------------------------------------------
// The team
// ---------------------------------------------------------------------------

/** A `YYYY-MM-DD` date as the pages show it, such as "3 Nov 2026", in UTC. */
export function shownDate(date: string): string {
  const d = new Date(`${date}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? date : d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

/** The dates of a team row. */
export function datesText(row: InvitationRow): Label {
  const s = startDate(row.start);
  const e = endDate(row.end);
  const start = s === null ? null : shownDate(s);
  const end = e === null ? null : shownDate(e);
  if (start === null) return t.label("setup.dates.unknown");
  return end === null ? t.label("setup.dates.from", { start }) : t.label("setup.dates.range", { start, end });
}

/** The status badge of a team row. */
export function statusBadge(row: InvitationRow): HTMLElement {
  const s = teamStatus(row);
  const text = t.label(`setup.status.${s}`);
  switch (s) {
    case "granted":
      return badge({ tone: "success", text });
    case "verified":
    case "accepted":
      return badge({ tone: "info", text });
    default:
      return badge({ tone: "neutral", text });
  }
}

/** The check badge of a team row: the server's live check (D3). A refusal names the rule only (R-CF-03). */
export function checkBadge(row: InvitationRow): HTMLElement {
  if (row.sod === "pass") return badge({ tone: "success", text: t.label("setup.check.pass") });
  if (row.sod === "fail") return h("span", {}, [badge({ tone: "error", text: t.label("setup.check.fail_rule") }), ...ruleHelp(row.rule)]);
  return badge({ tone: "warning", text: t.label("setup.check.unchecked") });
}

/** The team tables `#setup-team-tables`, one per role group, or one empty state while the team is empty. */
export function teamTables(rows: readonly InvitationRow[]): HTMLElement {
  if (rows.length === 0) {
    return h("div", { id: "setup-team-tables" }, [emptyState({ icon: "users", title: t.label("setup.team.empty_title"), text: t.label("setup.team.empty") })]);
  }
  // A group nobody holds a role in yet shows no table of its own.
  const tables = teamByGroup(rows).filter((g) => g.rows.length > 0).map((g) => {
    const name = t.label(`setup.team.group.${g.group}`);
    const head = h("thead", {}, [
      h("tr", {}, ["person", "role", "dates", "status", "checks"].map((c) => h("th", { scope: "col" }, [t.label(`setup.team.col.${c}`)]))),
    ]);
    const body =
      g.rows.length === 0
        ? [emptyRow(5, { icon: "users", title: t.label("setup.team.empty_title"), text: t.label("setup.team.empty") })]
        : g.rows.map((r) =>
            h("tr", { "data-invitation": r.id, "data-role": r.role, "data-status": teamStatus(r) }, [
              h("td", { class: "pid" }, [r.email]),
              h("td", {}, [roleLabel(r.role)]),
              h("td", { class: "dates" }, [datesText(r)]),
              h("td", {}, [statusBadge(r)]),
              h("td", {}, [checkBadge(r)]),
            ]),
          );
    return h("table", { class: "team-table", "data-group": g.group }, [
      h("caption", {}, [t.label("setup.team.caption", { group: name, n: String(g.rows.length) })]),
      head,
      h("tbody", {}, body),
    ]);
  });
  return h("div", { id: "setup-team-tables" }, tables.map((x) => h("div", { class: "table-wrap" }, [x])));
}

/** The badge kind of a separation of duties line. */
function sodKind(b: SodLine["badge"]): Tone {
  return b === "passed" ? "success" : b === "refused" ? "error" : b === "waiting" ? "warning" : "neutral";
}

/** The items of the live checks list. */
export function sodItems(lines: readonly SodLine[]): HTMLElement[] {
  return lines.map((l) =>
    h("li", { "data-rule": l.rule, "data-badge": l.badge }, [
      badge({ tone: sodKind(l.badge), text: t.label(`setup.sod.badge.${l.badge}`) }),
      " ",
      h("span", {}, [

        l.blocking === null ? t.label(l.text) : t.label(l.text, { role: roleLabel(l.blocking) }),
        ...ruleHelp(l.rule),
      ]),
    ]),
  );
}

// ---------------------------------------------------------------------------
// Progress
// ---------------------------------------------------------------------------

/** The compact strip of the nine milestones. */
export function milestoneStrip(ms: readonly Milestone[]): HTMLElement {
  return h(
    "ol",
    { id: "setup-strip", class: "strip", "aria-label": t.label("setup.progress.strip") },
    ms.map((m) => {
      const attrs: Record<string, string> = {
        class: m.condition === "done" ? "is-done" : m.condition === "current" ? "is-current" : "is-next",
        "data-milestone": m.id,
        "data-condition": m.condition,
      };
      if (m.condition === "current") attrs["aria-current"] = "step";
      return h("li", attrs, [t.label(`setup.milestone.short.${m.id}`)]);
    }),
  );
}

/** The journey list of the nine milestones, each with its next action and who acts. */
export function milestoneList(ms: readonly Milestone[]): HTMLElement {
  return h(
    "ol",
    { id: "setup-milestones", class: "journey-list milestones" },
    ms.map((m) => {
      const node = m.condition === "done" ? "complete" : m.condition === "current" ? "current" : "upcoming";
      const b =
        m.condition === "done"
          ? badge({ tone: "success", text: t.label("setup.progress.badge.done") })
          : m.condition === "current"
            ? badge({ tone: "info", text: t.label("setup.progress.badge.current") })
            : badge({ tone: "neutral", text: t.label("setup.progress.badge.upcoming") });
      const next = m.condition === "done" ? t.label("setup.milestone.next.none") : t.label(`setup.milestone.next.${m.id}`);
      const attrs: Record<string, string> = { class: `journey-node journey-node--${node}`, "data-milestone": m.id, "data-condition": m.condition };
      if (m.condition === "current") attrs["aria-current"] = "step";
      return h("li", attrs, [
        h("div", {}, [
          h("h3", {}, [`${m.number}. `, t.label(`setup.milestone.${m.id}`), " ", b]),
          h("p", {}, [t.label("setup.progress.next", { action: next })]),
          h("p", { class: "text-sm" }, [t.label("setup.progress.who", { who: t.label(`setup.milestone.who.${m.id}`) })]),
        ]),
      ]);
    }),
  );
}

/** One status cell: a glyph for sighted readers and the word for everyone. */
function cell(c: StatusCell): HTMLElement {
  const glyph = c === "done" ? "✓" : c === "waiting" ? "○" : "·";
  return h("td", { "data-cell": c }, [h("span", { "aria-hidden": "true" }, [glyph]), " ", t.label(`setup.progress.cell.${c}`)]);
}

/** The team status table `#setup-team-status`, grouped by Drafting, Judging and Operations. */
export function statusTable(rows: readonly InvitationRow[], active: boolean): HTMLElement {
  const cols = ["person", "role"].map((c) => t.label(`setup.team.col.${c}`));
  const more = ["invited", "accepted", "verified", "granted", "next"].map((c) => t.label(`setup.progress.col.${c}`));
  const body: HTMLElement[] = [];
  for (const g of teamByGroup(rows)) {
    if (g.rows.length === 0) continue;
    body.push(h("tr", { class: "group-row" }, [h("th", { scope: "colgroup", colspan: "7" }, [t.label(`setup.team.group.${g.group}`)])]));
    for (const r of g.rows) {
      const s = statusRow(r, active);
      body.push(
        h("tr", { "data-invitation": r.id, "data-role": r.role }, [
          h("td", { class: "pid" }, [r.email]),
          h("td", {}, [roleLabel(r.role)]),
          cell(s.invited),
          cell(s.accepted),
          cell(s.verified),
          cell(s.granted),
          h("td", {}, [t.label(s.next)]),
        ]),
      );
    }
  }
  return h("div", { class: "table-wrap" }, [
    h("table", { id: "setup-team-status", class: "status-table" }, [
      h("caption", {}, [t.label("setup.progress.team_caption", { n: String(rows.length) })]),
      h("thead", {}, [h("tr", {}, [...cols, ...more].map((c) => h("th", { scope: "col" }, [c])))]),
      h("tbody", {}, body),
    ]),
  ]);
}
