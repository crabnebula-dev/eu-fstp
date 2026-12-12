// The FSTP coordinator's pages (J5, M4 design section 2.2; lane W4c):
// intake, the declaration, the knock-out check, reviewer assignment and
// admission, the call board with the stage 1 close, and the notifiable
// conflict drafts.
//
// - R-CF-02: the coordinator declares per proposal before the knock-out
//   read, and sees only the title and the neutral summary before that.
// - R-EV-01: a failed criterion needs its reason, and an ineligible
//   proposal is offered no assignment.
// - R-CF-03, SoD-10 and SoD-11: the assignment checks show pass or fail
//   only, with no account and no reason.
// - I-07, I-08 and NOTE 3: the board records the stage 1 close and has
//   no control that states its outcome.
// - R-CF-04: notifiable conflicts reach the coordinator as drafts.

import { declaredHere, markDeclared } from "./declared.js";
import { act, anyObject } from "../grant/kit.js";
import { findingsStatusSection } from "../findings/panel.js";
import { h, type Child } from "../core/dom.js";
import type { I18n } from "../core/i18n.js";
import { contentSection, declarationBody, declarationForm, declarationViewSection, frame, guarded, idRoute, isContentView, isDeclarationView, pageI18n, proposalName, readOp, writeOp, type ContentView, type Frame, type JudgingPage, type PageEnv, type StateTag, stateChip, callName, titleWithCall } from "../reviewer/kit.js";
import { readKnockOut, type KnockOutChoice } from "./forms.js";
import { isParties, partiesTable, unmaskPanel } from "./unmask.js";
import { COORDINATOR_LABELS } from "./messages.en.js";
import { emptyState } from "../ui/feedback.js";
import { section } from "../ui/layout.js";
import { dataTable } from "../ui/list.js";
import {
  isAssignmentView,
  isBoard,
  isIntakeQueue,
  isNotifiableList,
  type AssignmentView,
  type ProposalRow,
} from "./models.js";
import { formErrors, choice, formEl, onSubmit, textArea, type ShownError } from "../ui/form.js";
import { button } from "../ui/button.js";
import type { MenuAction } from "../ui/menu.js";

function param(params: Readonly<Record<string, string>>, name: string): string {
  return params[name] ?? "";
}

// ---------------------------------------------------------------------------
// Intake
// ---------------------------------------------------------------------------

/**
 * The action links of one intake row, by its state (review finding U7):
 * the declaration and the knock-out check while the proposal is
 * SUBMITTED, and its reviewer assignments in every state where the
 * coordinator may read them (`fstp-access` `ASSIGNABLE`). An INELIGIBLE
 * proposal gets no link, since R-EV-01 gives it no further review.
 */
export function intakeActions(state: string): readonly ("declare" | "knock_out" | "assignments")[] {
  const out: ("declare" | "knock_out" | "assignments")[] = [];
  if (state === "SUBMITTED") {
    out.push("declare", "knock_out");
  }
  if (INTAKE_ASSIGNABLE.has(state)) {
    out.push("assignments");
  }
  return out;
}

/** The states in which the coordinator reads a proposal's assignments (`fstp-access` `ASSIGNABLE`). */
const INTAKE_ASSIGNABLE: ReadonlySet<string> = new Set([
  "SUBMITTED",
  "STAGE1",
  "NOT_SELECTED",
  "STAGE2",
  "RANKED",
  "IRC_REVIEW",
  "DEFERRED",
  "DECLINED",
  "NEGOTIATION",
  "WITHDRAWN",
  "GRANTED",
  "IN_EXECUTION",
  "COMPLETED",
  "TERMINATED",
]);

/** The action links of one intake row, or a note that the row has none. */
function intakeLinks(t: I18n, proposal: string, state: string): HTMLElement {
  const paths = {
    declare: `/app/proposals/${proposal}/declaration`,
    knock_out: `/app/proposals/${proposal}/knock-out`,
    assignments: `/app/proposals/${proposal}/assignments`,
  } as const;
  const actions = intakeActions(state);
  if (actions.length === 0) {
    return h("p", {}, [t.label("coord.intake.no_action", { id: proposal })]);
  }
  // The content route refuses until the declaration is recorded, so the
  // knock-out check sits behind a disclosure button, "After your
  // declaration". It shows at once when this document recorded the
  // declaration (`declared.ts`).
  return h(
    "div",
    { class: "row-actions" },
    actions.map((a) => {
      const link = h("a", { href: paths[a] }, [t.label(`coord.intake.${a}`, { id: proposal })]);
      if (a !== "knock_out" || declaredHere(proposal)) {
        return link;
      }
      const id = `knock-out-${proposal}`;
      const shown = h("span", { id, hidden: true }, [link]);
      const toggle = h(
        "button",
        { type: "button", class: "btn--small", "aria-expanded": "false", "aria-controls": id },
        [t.label("coord.intake.after_declaration", { id: proposal })],
      );
      toggle.addEventListener("click", () => {
        const open = shown.hidden;
        shown.hidden = !open;
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
      return h("span", {}, [toggle, " ", shown]);
    }),
  );
}

async function mountIntake(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const call = param(params, "call");
  const f = frame(env, t, t.label("coord.intake.title"));
  await guarded(f, async () => {
    const queue = await readOp(env, "intake.queue", { call }, isIntakeQueue);
    if (!queue.ok) {
      f.problem(queue.problem);
      f.show([]);
      return;
    }
    const rows = queue.data.proposals;
    if (rows.length === 0) {
      f.show([emptyState({ icon: "clipboard-list", title: t.label("coord.intake.none_title"), text: t.label("coord.intake.none") })]);
      return;
    }
    f.show([
      dataTable<ProposalRow>({
        id: "intake-table",
        caption: t.label("coord.intake.caption"),
        primary: { header: t.label("coord.col_proposal"), cell: (r) => ({ title: r.title === "" ? null : r.title, detail: proposalName(t, r.proposal) }) },
        columns: [
          { header: t.label("coord.col_state"), kind: "badges", cell: (r) => [stateChip(t, r.state)] },
          { header: t.label("coord.col_pages"), cell: (r) => [intakeLinks(t, r.proposal, r.state)] },
        ],
        rows,
        rowHooks: (r) => ({ data: { "data-proposal": r.proposal, "data-state": r.state } }),
        missing: t.label("coord.missing"),
        empty: { icon: "clipboard-list", title: t.label("coord.intake.none_title"), text: t.label("coord.intake.none") },
      }),
    ]);
  });
}

// ---------------------------------------------------------------------------
// Declaration (R-CF-02)
// ---------------------------------------------------------------------------

async function mountDeclaration(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const proposal = param(params, "proposal");
  const f = frame(env, t, t.label("coord.decl.title", { id: proposal }));
  await guarded(f, async () => {
    const view = await readOp(env, "review.declaration_view", { proposal }, isDeclarationView);
    if (!view.ok) {
      f.problem(view.problem);
      f.show([]);
      return;
    }
    // The three steps of the eligibility check (`coordinator-conflict`
    // prototype). Reading and recording open on the knock-out page once
    // the declaration of no conflict is recorded (R-CF-02); the steps
    // change in place when it is.
    const summary = declarationViewSection(t, view.data);
    const read = h("div", {}, [h("p", {}, [t.label("coord.decl.locked")])]);
    const record = h("div", {}, [h("p", {}, [t.label("coord.decl.locked")])]);
    const step = (id: string, title: string, body: Child[]): HTMLElement => section({ id, title, body });
    const declare = h("div", {}, [
      summary,
      declarationForm(
        t,
        f,
        async (d) => {
          const answer = await writeOp(env, "review.declare_proposal", { proposal }, declarationBody(d));
          if (!answer.ok && !d.conflicted) {
            // A second declaration of no conflict is refused. The link
            // then says when it applies, and the page claims nothing.
            const ko = `/app/proposals/${proposal}/knock-out`;
            record.replaceChildren(
              h("p", {}, [h("a", { href: ko }, [t.label("coord.decl.declared_before", { id: proposal })])]),
            );
          }
          return answer;
        },
        async (d) => {
          declare.replaceChildren(summary);
          if (!d.conflicted) {
            markDeclared(proposal);
          }
          if (d.conflicted) {
            read.replaceChildren(h("p", {}, [t.label("coord.decl.conflicted")]));
            record.replaceChildren(h("p", {}, [t.label("coord.decl.conflicted")]));
            return;
          }
          const ko = `/app/proposals/${proposal}/knock-out`;
          read.replaceChildren(h("p", {}, [h("a", { href: ko }, [t.label("coord.decl.read", { id: proposal })])]));
          record.replaceChildren(h("p", {}, [h("a", { href: ko }, [t.label("coord.decl.next", { id: proposal })])]));
        },
      ),
    ]);
    f.show([
      step("step-declare", t.label("coord.decl.step_declare"), [declare]),
      step("step-read", t.label("coord.decl.step_read"), [read]),
      step("step-record", t.label("coord.decl.step_record"), [record]),
    ]);
  });
}

// ---------------------------------------------------------------------------
// Knock-out (R-EV-01)
// ---------------------------------------------------------------------------

/**
 * The state of `proposal` after a knock-out: its row in the intake queue
 * of `call`, else the assignment view, which answers in INELIGIBLE too.
 * Null when neither holds it.
 */
async function stateAfterKnockOut(env: PageEnv, call: string, proposal: string): Promise<StateTag | null> {
  const queue = await readOp(env, "intake.queue", { call }, isIntakeQueue);
  const row: ProposalRow | undefined = queue.ok ? queue.data.proposals.find((r) => r.proposal === proposal) : undefined;
  if (row !== undefined) {
    return row.state;
  }
  const view = await readOp(env, "review.assignments", { proposal }, isAssignmentView);
  return view.ok ? view.data.state : null;
}

function knockOutForm(
  env: PageEnv,
  t: I18n,
  f: Frame,
  view: ContentView,
  criteria: readonly { readonly id: string; readonly text: string }[],
): HTMLFormElement {
  const groups = criteria.map((c) => {
    const pass = choice({ type: "radio", id: `knockout-${c.id}-pass`, name: `knockout-${c.id}`, value: "pass", label: t.label("coord.ko.pass") });
    const fail = choice({ type: "radio", id: `knockout-${c.id}-fail`, name: `knockout-${c.id}`, value: "fail", label: t.label("coord.ko.fail") });
    const legend = h("legend", {}, [c.text]);
    return { criterion: c, pass, fail, legend, root: h("fieldset", {}, [legend, pass.root, fail.root]) };
  });
  const reason = textArea({ id: "knockout-reason", label: t.label("coord.ko.reason"), rows: 4 });
  const submit = button({ kind: "submit", id: "knockout-submit", label: t.label("coord.ko.submit"), variant: "primary" });
  const form = formEl("knockout-form", [
    h("h2", { id: "knockout-heading" }, [t.label("coord.ko.heading")]),
    h("p", {}, [t.label("coord.ko.intro")]),
    ...groups.map((g) => g.root),
    reason.root,
    submit,
  ]);
  form.setAttribute("aria-labelledby", "knockout-heading");
  const errors = formErrors(form, "knockout-errors", t.label("kit.errors_title"));
  onSubmit(form, submit, async () => {
    const results: Record<string, KnockOutChoice> = {};
    for (const g of groups) {
      results[g.criterion.id] = g.pass.control.checked ? "pass" : g.fail.control.checked ? "fail" : null;
    }
    const read = readKnockOut(
      criteria.map((c) => c.id),
      { results, reason: reason.control.value },
    );
    if (!read.ok) {
      errors.show(
        read.errors.map((e): ShownError => {
          const g = groups.find((x) => x.criterion.id === e.field);
          return g === undefined
            ? { control: reason.control, message: t.label("coord.ko.err_reason") }
            : {
                control: g.pass.control,
                message: t.label("coord.ko.err_choice", { text: g.criterion.text }),
                after: g.legend,
              };
        }),
      );
      return;
    }
    errors.clear();
    f.clearAlert();
    const answer = await writeOp(env, "review.knock_out", { proposal: view.proposal }, read.value);
    if (!answer.ok) {
      f.problem(answer.problem);
      return;
    }
    f.status(t.label("coord.ko.recorded"));
    const state = await stateAfterKnockOut(env, view.call, view.proposal);
    if (state !== null) {
      f.state(state);
    }
    f.show([contentSection(t, view)]);
  }, f.failed);
  return form;
}

async function mountKnockOut(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const proposal = param(params, "proposal");
  const f = frame(env, t, t.label("coord.ko.title", { id: proposal }));
  await guarded(f, async () => {
    const content = await readOp(env, "review.read_content", { proposal }, isContentView);
    if (!content.ok) {
      f.problem(content.problem);
      f.show([
        h("p", {}, [
          h("a", { href: `/app/proposals/${proposal}/declaration` }, [t.label("coord.ko.declare_first")]),
        ]),
      ]);
      return;
    }
    const view = content.data;
    f.state(view.state);
    if (view.state !== "SUBMITTED") {
      f.show([contentSection(t, view)]);
      return;
    }
    const queue = await readOp(env, "intake.queue", { call: view.call }, isIntakeQueue);
    if (!queue.ok) {
      f.problem(queue.problem);
      f.show([contentSection(t, view)]);
      return;
    }
    f.show([contentSection(t, view), knockOutForm(env, t, f, view, queue.data.knock_out)]);
  });
}

// ---------------------------------------------------------------------------
// Assignment and admission (R-CF-03, SoD-10, SoD-11)
// ---------------------------------------------------------------------------

/** States in which reviewers may still be assigned. Interim, pending Daniel. */
const ASSIGNABLE: ReadonlySet<string> = new Set(["SUBMITTED", "STAGE1", "STAGE2"]);

function checksSection(t: I18n, v: AssignmentView): HTMLElement {
  const outcome = (o: "pass" | "fail") => (o === "pass" ? t.label("coord.assign.pass") : t.label("coord.assign.fail"));
  return section({
    titleId: "checks-heading",
    title: t.label("coord.assign.checks"),
    body: [
      h("p", { id: "check-p39", "data-check": v.checks.p39 }, [t.label("coord.assign.p39", { outcome: outcome(v.checks.p39) })]),
      h("p", { id: "check-proximity", "data-check": v.checks.proximity }, [t.label("coord.assign.proximity", { outcome: outcome(v.checks.proximity) })]),
    ],
  });
}

async function mountAssignments(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const proposal = param(params, "proposal");
  const f = frame(env, t, t.label("coord.assign.title", { id: proposal }));
  const render = async (): Promise<void> => {
    const view = await readOp(env, "review.assignments", { proposal }, isAssignmentView);
    if (!view.ok) {
      f.problem(view.problem);
      f.show([]);
      return;
    }
    const v = view.data;
    f.state(v.state);
    // ADR-023: the coordinator may see who is behind each reviewer handle.
    // The parties read names the programme the unmask goes to. A refused
    // read offers no unmask control.
    const parties = await readOp(env, "identity.parties", { proposal }, isParties);
    const programme = parties.ok ? parties.data.programme : null;
    const parts: Child[] = [checksSection(t, v)];
    const open = ASSIGNABLE.has(v.state);
    // Q38 (Daniel, 2026-11-22: "Step-up, batched"): the coordinator ticks
    // the reviewers to add and the assignments to remove, then confirms
    // all of them once, with one step-up (I-78).
    const removals: { readonly assignment: string; readonly control: HTMLInputElement }[] = [];
    const panel = programme === null ? null : unmaskPanel(env, t, f, programme);
    const removeCell = (a: { readonly assignment: string; readonly label: string }): Child[] => {
      const remove = choice({ type: "checkbox", id: `unassign-${a.assignment}`, name: "unassign", label: t.label("coord.assign.remove", { member: a.label }) });
      removals.push({ assignment: a.assignment, control: remove.control });
      return [remove.root];
    };
    const assigned = dataTable({
      id: "assigned-list",
      caption: t.label("coord.assign.assigned"),
      primary: { header: t.label("coord.col_reviewer"), cell: (a) => ({ title: a.label === "" ? null : a.label }) },
      columns: open ? [{ header: t.label("coord.col_remove"), cell: removeCell }] : [],
      rows: v.assigned,
      rowHooks: (a) => ({ data: { "data-assignment": a.assignment } }),
      ...(panel === null
        ? {}
        : {
            actions: {
              header: t.label("coord.col_action"),
              menuLabel: t.label("coord.actions"),
              menuName: (a: { readonly assignment: string; readonly label: string }) => t.label("coord.actions_for", { name: a.label }),
              of: (a: { readonly assignment: string; readonly label: string }) => [panel.action("assignment", a.assignment, a.label)],
              onFailure: f.failed,
            },
          }),
      missing: t.label("coord.missing"),
      empty: { title: t.label("coord.assign.none_title"), text: t.label("coord.assign.none") },
    });
    parts.push(
      section({
        titleId: "assigned-heading",
        title: t.label("coord.assign.assigned"),
        body: panel === null ? [assigned] : [assigned, panel.root],
      }),
    );
    if (programme !== null) {
      parts.push(
        h("p", {}, [
          h("a", { id: "unmask-parties-link", href: `/app/proposals/${proposal}/parties` }, [
            t.label("coord.unmask.reviewer_link", { id: proposal }),
          ]),
        ]),
      );
    }
    if (!open) {
      parts.push(h("p", {}, [t.label("coord.assign.closed")]));
      f.show(parts);
      return;
    }
    const additions = v.candidates.map((c) => ({
      account: c.account,
      choice: choice({ type: "checkbox", id: `assign-${c.account}`, name: "assign", label: t.label("coord.assign.add", { member: c.label }) }),
    }));
    const submit = button({ kind: "submit", id: "assign-submit", label: t.label("coord.assign.submit"), variant: "primary" });
    const form = formEl("assign-form", [
      h("fieldset", { id: "assign-candidates" }, [
        h("legend", {}, [t.label("coord.assign.reviewer")]),
        ...(additions.length === 0 ? [h("p", {}, [t.label("coord.assign.no_candidates")])] : additions.map((a) => a.choice.root)),
      ]),
      h("p", { class: "fstp-hint" }, [t.label("coord.assign.once")]),
      submit,
    ]);
    const errors = formErrors(form, "assign-errors", t.label("kit.errors_title"));
    onSubmit(form, submit, async () => {
      const assign = additions
        .filter((a) => a.choice.control.checked)
        .map((a) => ({ kind: { type: "Reviewer" }, reviewer: a.account }));
      const unassign = removals.filter((r) => r.control.checked).map((r) => ({ assignment: r.assignment }));
      if (assign.length === 0 && unassign.length === 0) {
        errors.show([{ control: additions[0]?.choice.control ?? submit, message: t.label("coord.assign.err_reviewer") }]);
        return;
      }
      errors.clear();
      f.clearAlert();
      const answer = await act(env, "review.assign_batch", { proposal }, { assign, unassign }, anyObject);
      if (!answer.ok) {
        f.problem(answer.problem);
        return;
      }
      f.status(t.label("coord.assign.applied"));
      await render();
    }, f.failed);
    parts.push(form);
    if (v.state === "SUBMITTED") {
      const admit = button({ kind: "action", id: "admit-submit", label: t.label("coord.assign.admit"), variant: "secondary", onFailure: f.failed, onPress: async () => {
        f.clearAlert();
        const answer = await writeOp(env, "review.admit", { proposal }, {});
        if (!answer.ok) {
          f.problem(answer.problem);
          return;
        }
        f.status(t.label("coord.assign.admitted"));
        await render();
      } });
      parts.push(admit);
    }
    f.show(parts);
  };
  await guarded(f, render);
}

// ---------------------------------------------------------------------------
// Board and the stage 1 close (I-07, I-08, NOTE 3)
// ---------------------------------------------------------------------------

/**
 * The states a proposal reaches only after its selection for stage 2
 * (`02-domain/state-machine.md`): STAGE2 and every state after it.
 * NOT_SELECTED and WITHDRAWN are left out, since either may come before
 * or after the selection.
 */
const AFTER_SELECTION: ReadonlySet<StateTag> = new Set<StateTag>([
  "STAGE2",
  "RANKED",
  "IRC_REVIEW",
  "DEFERRED",
  "DECLINED",
  "NEGOTIATION",
  "GRANTED",
  "IN_EXECUTION",
  "COMPLETED",
  "TERMINATED",
]);

async function mountBoard(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const call = param(params, "call");
  const f = frame(env, t, t.label("coord.board.title", { call: callName(t, call) }));
  titleWithCall(f, t, call, (name) => t.label("coord.board.title", { call: name }));
  const render = async (): Promise<void> => {
    const board = await readOp(env, "call.board", { call }, isBoard);
    if (!board.ok) {
      f.problem(board.problem);
      f.show([]);
      return;
    }
    if (board.data.length === 0) {
      f.show([emptyState({ icon: "clipboard-list", title: t.label("coord.board.none_title"), text: t.label("coord.board.none") })]);
      return;
    }
    // NOTE 3: the coordinator records the close; the button states no outcome.
    const closeAction = (r: ProposalRow): MenuAction => ({
      id: `close-stage1-${r.proposal}`,
      label: t.label("coord.board.close", { id: r.proposal }),
      onPress: async () => {
        f.clearAlert();
        const answer = await writeOp(env, "review.close_stage1", { proposal: r.proposal }, {});
        if (!answer.ok) {
          f.problem(answer.problem);
          return;
        }
        f.status(t.label("coord.board.closed", { id: r.proposal }));
        await render();
      },
    });
    const table = dataTable<ProposalRow>({
      id: "board-table",
      caption: t.label("coord.board.caption"),
      primary: { header: t.label("coord.col_proposal"), cell: (r) => ({ title: r.title === "" ? null : r.title, detail: proposalName(t, r.proposal) }) },
      columns: [
        { header: t.label("coord.col_state"), kind: "badges", cell: (r) => [stateChip(t, r.state)] },
        // ADR-023: the people of the proposal, each with an Unmask control.
        {
          header: t.label("coord.col_people"),
          cell: (r) => [
            h("a", { id: `unmask-link-${r.proposal}`, href: `/app/proposals/${r.proposal}/parties` }, [
              t.label("coord.unmask.link", { id: r.proposal }),
            ]),
          ],
        },
      ],
      rows: board.data,
      rowHooks: (r) => ({ data: { "data-proposal": r.proposal, "data-state": r.state } }),
      actions: {
        header: t.label("coord.col_action"),
        menuLabel: t.label("coord.actions"),
        menuName: (r) => t.label("coord.actions_for", { name: proposalName(t, r.proposal) }),
        of: (r) => (r.state === "STAGE1" ? [closeAction(r)] : []),
        onFailure: f.failed,
      },
      missing: t.label("coord.missing"),
      empty: { icon: "clipboard-list", title: t.label("coord.board.none_title"), text: t.label("coord.board.none") },
    });
    // NOTE 3, R-EV-01: a selected proposal keeps counting as selected once
    // it moves past STAGE2. Each close is recorded on its own, so while a
    // proposal still waits for its close the page says the counts cover
    // the closes recorded so far, and are no final result yet.
    const selected = board.data.filter((r) => AFTER_SELECTION.has(r.state)).length;
    const notSelected = board.data.filter((r) => r.state === "NOT_SELECTED").length;
    const waiting = board.data.filter((r) => r.state === "STAGE1").length;
    const ranked = board.data.some((r) => AFTER_SELECTION.has(r.state) && r.state !== "STAGE2");
    // M7 lane L-UI: findings pending or a count per proposal, never a statement.
    const assessment = await findingsStatusSection(env, call, f);
    f.show([
      h("h2", { id: "board-summary" }, [
        t.label("coord.board.summary", { selected: String(selected), not_selected: String(notSelected) }),
      ]),
      ...(waiting > 0
        ? [
            h("p", { id: "board-pending", class: "fstp-hint" }, [
              t.label(waiting === 1 ? "coord.board.pending_one" : "coord.board.pending_other", { count: String(waiting) }),
            ]),
          ]
        : []),
      ...(ranked ? [h("p", { class: "fstp-hint" }, [t.label("coord.board.summary_note")])] : []),
      h("p", {}, [t.label("coord.board.note")]),
      table,
      ...(assessment === null ? [] : [assessment]),
    ]);
  };
  await guarded(f, render);
}

// ---------------------------------------------------------------------------
// Notifiable conflicts (R-CF-04)
// ---------------------------------------------------------------------------

async function mountNotifiable(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const call = param(params, "call");
  const f = frame(env, t, t.label("coord.notif.title", { call: callName(t, call) }));
  titleWithCall(f, t, call, (name) => t.label("coord.notif.title", { call: name }));
  await guarded(f, async () => {
    const drafts = await readOp(env, "review.notifiable_conflicts", { call }, isNotifiableList);
    if (!drafts.ok) {
      f.problem(drafts.problem);
      f.show([]);
      return;
    }
    const items = drafts.data.map((d) =>
      h("li", { "data-proposal": d.proposal }, [t.label("coord.notif.draft", { id: d.proposal })]),
    );
    f.show([
      h("p", {}, [t.label("coord.notif.intro")]),
      h("ul", { id: "notifiable-list" }, items),
      ...(items.length === 0 ? [emptyState({ title: t.label("coord.notif.none_title"), text: t.label("coord.notif.none") })] : []),
    ]);
  });
}

// ---------------------------------------------------------------------------
// Unmask (ADR-023, I-17 as amended 2026-11-15)
// ---------------------------------------------------------------------------

async function mountParties(env: PageEnv, params: Readonly<Record<string, string>>): Promise<void> {
  const t = pageI18n(env, COORDINATOR_LABELS);
  const proposal = param(params, "proposal");
  const f = frame(env, t, t.label("coord.unmask.title", { id: proposal }));
  await guarded(f, async () => {
    const parties = await readOp(env, "identity.parties", { proposal }, isParties);
    if (!parties.ok) {
      f.problem(parties.problem);
      f.show([]);
      return;
    }
    f.show(partiesTable(env, t, f, parties.data));
  });
}

/** The FSTP coordinator's pages (J5). */
export const COORDINATOR_PAGES: readonly JudgingPage[] = [
  { route: idRoute("coordinator.intake", "/app/calls/{call}/intake", ["call"]), mount: mountIntake },
  {
    route: idRoute("coordinator.declaration", "/app/proposals/{proposal}/declaration", ["proposal"]),
    mount: mountDeclaration,
  },
  { route: idRoute("coordinator.knock_out", "/app/proposals/{proposal}/knock-out", ["proposal"]), mount: mountKnockOut },
  {
    route: idRoute("coordinator.assignments", "/app/proposals/{proposal}/assignments", ["proposal"]),
    mount: mountAssignments,
  },
  { route: idRoute("coordinator.board", "/app/calls/{call}/board", ["call"]), mount: mountBoard },
  {
    route: idRoute("coordinator.notifiable", "/app/calls/{call}/notifiable-conflicts", ["call"]),
    mount: mountNotifiable,
  },
  // ADR-023: the people of one proposal and the staff of its programme.
  { route: idRoute("coordinator.parties", "/app/proposals/{proposal}/parties", ["proposal"]), mount: mountParties },
];
