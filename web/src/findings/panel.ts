// The assessment panels of the Judging pages (M7 design section 7;
// R-LA-03, R-LA-08, I-10).
//
// - The reviewer's findings panel, `#findings`, on the assignment page:
//   each finding's kind, severity and statement, and "Agree" and
//   "Dispute" buttons (`review.mark_finding`). A mark feeds calibration
//   and never changes the proposal (I-10). No confidence and no score is
//   shown.
// - The coordinator's assessment status, `#findings-status`, on the call
//   board: per proposal "Findings pending" or a count, never a statement.
// - Both carry the AI disclosure, and a synthetic demo run says so.
//
// Statements are untrusted data and reach the page as text nodes only.

import { h, type Child } from "../core/dom.js";
import type { I18n, Label } from "../core/i18n.js";
import { callOp, guarded, pageI18n, writeOp, type Frame, type PageEnv } from "../reviewer/kit.js";
import { readMyRoles } from "../home/model.js";
import { FINDINGS_LABELS } from "./messages.en.js";
import { emptyState } from "../ui/feedback.js";
import { dataTable } from "../ui/list.js";
import type { MenuAction } from "../ui/menu.js";
import {
  decodeFindingsStatus,
  decodeRefusedStages,
  decodeReviewFindings,
  type Assessor,
  type FindingsStatus,
  type RefusedStage,
  type ReviewFinding,
} from "./model.js";
import { button, whileBusy } from "../ui/button.js";

/** The labels of the panels, under the page's terminology. */
export function findingsI18n(env: PageEnv): I18n {
  return pageI18n(env, FINDINGS_LABELS);
}

/** The AI disclosure (R-LA-08), and the demo note for a synthetic run. */
export function disclosure(t: I18n, assessor: Assessor | null): HTMLElement {
  const parts: Child[] = [t.label("ai.disclosure")];
  if (assessor !== null) {
    parts.push(" ", t.label(assessor === "synthetic" ? "ai.synthetic" : "ai.model"));
  }
  return h("p", { class: "fstp-hint ai-disclosure", "data-assessor": assessor ?? "unknown" }, parts);
}

function markText(t: I18n, m: ReviewFinding["mark"]): Label {
  return t.label(m === null ? "rev.findings.mark.none" : `rev.findings.mark.${m}`);
}

/**
 * The notice of stages the validator dropped from the assessment (issue 6
 * M3, I-10, H-03), or null when none were. A plain status region: the
 * count, then each stage and its refusal code as fixed labels chosen from
 * the allowlisted identifiers. No model output is shown, and no control:
 * no operation lets staff start an assessment again.
 */
export function refusedNotice(t: I18n, rows: readonly RefusedStage[]): HTMLElement | null {
  if (rows.length === 0) {
    return null;
  }
  const lead =
    rows.length === 1
      ? t.label("rev.findings.refused.one")
      : t.label("rev.findings.refused.other", { count: String(rows.length) });
  const items = rows.map((r) =>
    h("li", { "data-stage": r.stage, "data-code": r.code }, [
      t.label("rev.findings.refused.item", {
        stage: t.label(`refused.stage.${r.stage}`),
        reason: t.label(`refused.code.${r.code}`),
        code: r.code,
      }),
    ]),
  );
  return h(
    "div",
    { id: "findings-refused", role: "status", class: "callout", "data-refused": String(rows.length) },
    [h("p", {}, [lead]), h("p", {}, [t.label("rev.findings.refused.lead")]), h("ul", {}, items)],
  );
}

/**
 * The reviewer's findings panel for `assignment`. It reads
 * `review.findings` itself and re-reads after each mark.
 */
export async function findingsSection(env: PageEnv, f: Frame, assignment: string): Promise<HTMLElement> {
  const t = findingsI18n(env);
  const section = h("section", { id: "findings", "aria-labelledby": "findings-heading" });
  const render = async (): Promise<void> => {
    const answer = await callOp(env, "review.findings", { assignment }, undefined, (v): v is unknown =>
      decodeReviewFindings(v) !== null,
    );
    const rows = answer.ok ? decodeReviewFindings(answer.data) : null;
    const children: Child[] = [h("h2", { id: "findings-heading" }, [t.label("rev.findings.heading")])];
    if (rows === null) {
      children.push(disclosure(t, null), h("p", { id: "findings-unavailable" }, [t.label("rev.findings.unavailable")]));
      section.replaceChildren(...children);
      return;
    }
    children.push(disclosure(t, rows[0]?.assessor ?? null));
    // The notice is extra. A refused or failed read leaves the findings
    // as they are, with no notice.
    const dropped = await callOp(env, "review.findings_refusals", { assignment }, undefined, (v): v is unknown =>
      decodeRefusedStages(v) !== null,
    );
    const notice = dropped.ok ? refusedNotice(t, decodeRefusedStages(dropped.data) ?? []) : null;
    if (notice !== null) {
      children.push(notice);
    }
    if (rows.length === 0) {
      children.push(emptyState({ title: t.label("rev.findings.none_title"), text: t.label("rev.findings.none"), attrs: { id: "findings-none" } }));
      section.replaceChildren(...children);
      return;
    }
    children.push(h("p", {}, [t.label("rev.findings.lead")]));
    const items = rows.map((r, i) => {
      const n = String(i + 1);
      const agree = button({ kind: "plain", id: `finding-agree-${r.finding}`, label: t.label("rev.findings.agree"), variant: "secondary" });
      const dispute = button({ kind: "plain", id: `finding-dispute-${r.finding}`, label: t.label("rev.findings.dispute"), variant: "secondary" });
      agree.setAttribute("aria-label", t.label("rev.findings.agree_named", { n }));
      dispute.setAttribute("aria-label", t.label("rev.findings.dispute_named", { n }));
      agree.setAttribute("aria-pressed", r.mark === "Agreed" ? "true" : "false");
      dispute.setAttribute("aria-pressed", r.mark === "Disputed" ? "true" : "false");
      const mark = (m: "Agreed" | "Disputed", b: HTMLButtonElement): void => {
        b.addEventListener("click", () => {
          void guarded(f, () =>
            whileBusy(b, async () => {
              f.clearAlert();
              const done = await writeOp(env, "review.mark_finding", { finding: r.finding }, { mark: m });
              if (!done.ok) {
                f.problem(done.problem);
                return;
              }
              f.status(t.label("rev.findings.marked"));
              await render();
            }),
          );
        });
      };
      mark("Agreed", agree);
      mark("Disputed", dispute);
      return h(
        "li",
        {
          class: "finding",
          "data-finding": r.finding,
          "data-kind": r.kind,
          "data-severity": r.severity,
          "data-mark": r.mark ?? "none",
        },
        [
          h("h3", {}, [
            t.label("rev.findings.item", { n }),
            ": ",
            t.label(`kind.${r.kind}`),
            ", ",
            t.label(`severity.${r.severity}`),
          ]),
          h("p", { class: "finding-statement" }, [r.statement]),
          h("p", { class: "finding-mark" }, [markText(t, r.mark)]),
          h("p", {}, [agree, " ", dispute]),
        ],
      );
    });
    children.push(h("ol", { id: "findings-list" }, items));
    section.replaceChildren(...children);
  };
  await render();
  return section;
}

function statusText(t: I18n, s: FindingsStatus): Label {
  if (s.status === "pending") {
    return t.label("coord.findings.pending");
  }
  return s.findings === 1
    ? t.label("coord.findings.count_one")
    : t.label("coord.findings.count_other", { count: String(s.findings) });
}

/**
 * The coordinator's cell for a proposal: the status, the number of dropped
 * checks, and whether the assessment can run again (issue 6 M3, I-10).
 * ADR-035: a proposal the platform's check flagged waits for the
 * coordinator before any AI assessment. The submission itself stands.
 */
export function statusCell(t: I18n, s: FindingsStatus): Child[] {
  const parts: Child[] = [statusText(t, s)];
  if (s.integrity === "held") {
    const what = s.reasons.map((r) => t.label(`coord.integrity.reason.${r}`)).join("; ");
    parts.push(" ", h("span", { class: "integrity-held" }, [t.label("coord.integrity.held", { what })]));
  } else if (s.integrity === "released") {
    parts.push(" ", t.label("coord.integrity.released"));
  }
  if (s.refused === 0) {
    return parts;
  }
  parts.push(
    " ",
    s.refused === 1
      ? t.label("coord.findings.refused_one")
      : t.label("coord.findings.refused_other", { count: String(s.refused) }),
  );
  if (s.rerun !== "available") {
    parts.push(" ", t.label(s.rerun === "in_flight" ? "coord.findings.rerun_in_flight" : "coord.findings.rerun_used_up"));
  }
  return parts;
}

/**
 * The coordinator's actions on a proposal: the release of a held
 * proposal (ADR-035), and the re-run while a dropped check can be run
 * again (issue 6 M3, I-10). Only the status section, which only the
 * call's coordinator gets, offers them. The re-run is the `assess.rerun`
 * operation.
 */
export function statusActions(
  t: I18n,
  s: FindingsStatus,
  rerun: (proposal: string) => Promise<void>,
  release: (proposal: string) => Promise<void>,
): MenuAction[] {
  const out: MenuAction[] = [];
  if (s.integrity === "held") {
    out.push({ id: `findings-release-${s.proposal}`, label: t.label("coord.integrity.release_named", { id: s.proposal }), onPress: () => release(s.proposal) });
  }
  if (s.refused > 0 && s.rerun === "available") {
    out.push({ id: `findings-rerun-${s.proposal}`, label: t.label("coord.findings.rerun_named", { id: s.proposal }), onPress: () => rerun(s.proposal) });
  }
  return out;
}

/**
 * The coordinator's assessment status of `call`: per submitted proposal,
 * "Findings pending" or a count. Never a statement (I-10).
 */
export async function findingsStatusSection(env: PageEnv, call: string, f?: Frame): Promise<HTMLElement | null> {
  // The read is the coordinator's alone (M7 design section 7). Other
  // readers of the call board, such as the programme manager, would only
  // be refused, so the section is left out for them.
  const me = await callOp(env, "me.roles", {}, undefined, (v): v is unknown => readMyRoles(v) !== null);
  const roles = me.ok ? readMyRoles(me.data) : null;
  const coordinates =
    roles !== null &&
    roles.roles.some((b) => b.role === "fstp_coordinator" && b.proposal === null && b.calls.includes(call));
  if (!coordinates) {
    return null;
  }
  const t = findingsI18n(env);
  const section = h("section", { id: "findings-status", "aria-labelledby": "findings-status-heading" });
  const render = async (): Promise<void> => {
  const answer = await callOp(env, "assess.findings_status", { call }, undefined, (v): v is unknown =>
    decodeFindingsStatus(v) !== null,
  );
  const rows = answer.ok ? decodeFindingsStatus(answer.data) : null;
  const rerun = async (proposal: string): Promise<void> => {
    if (f === undefined) {
      return;
    }
    await guarded(f, async () => {
      f.clearAlert();
      const done = await writeOp(env, "assess.rerun", { proposal }, {});
      if (!done.ok) {
        f.problem(done.problem);
        return;
      }
      f.status(t.label("coord.findings.rerun_started"));
      await render();
    });
  };
  const release = async (proposal: string): Promise<void> => {
    if (f === undefined) {
      return;
    }
    await guarded(f, async () => {
      f.clearAlert();
      const done = await writeOp(env, "assess.release_integrity", { proposal }, {});
      if (!done.ok) {
        f.problem(done.problem);
        return;
      }
      f.status(t.label("coord.integrity.released_now"));
      await render();
    });
  };
  const children: Child[] = [
    h("h2", { id: "findings-status-heading" }, [t.label("coord.findings.heading")]),
    disclosure(t, null),
    h("p", {}, [t.label("coord.findings.lead")]),
  ];
  if (rows === null) {
    children.push(h("p", {}, [t.label("coord.findings.unavailable")]));
  } else {
    children.push(
      dataTable<FindingsStatus>({
        id: "findings-status-table",
        caption: t.label("coord.findings.caption"),
        primary: { header: t.label("coord.findings.col_proposal"), cell: (r) => ({ title: t.label("coord.findings.proposal", { id: r.proposal }) }) },
        columns: [{ header: t.label("coord.findings.col_status"), cell: (r) => statusCell(t, r) }],
        rows,
        rowHooks: (r) => ({ data: { "data-findings-proposal": r.proposal, "data-findings-status": r.status } }),
        actions: {
          header: t.label("coord.findings.col_actions"),
          menuLabel: t.label("coord.findings.actions"),
          menuName: (r) => t.label("coord.findings.actions_for", { id: r.proposal }),
          of: (r) => statusActions(t, r, rerun, release),
          onFailure: (e) => f?.failed(e),
        },
        missing: t.label("coord.findings.missing"),
        empty: { icon: "file-text", title: t.label("coord.findings.none_title"), text: t.label("coord.findings.none") },
      }),
    );
  }
  section.replaceChildren(...children);
  };
  await render();
  return section;
}
