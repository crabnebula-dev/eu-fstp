// The read models of the FSTP coordinator's pages (J5, design section
// 3.6; lane W4c), with closed checks. Interim, pending Daniel and the
// read models of lane W3b: the members are this lane's reading of
// `GetIntakeQueue`, `GetCallBoard`, `ListNotifiableConflicts` and the
// assignment view. None carries an identity field of an applicant
// (I-17). Committee members appear by the label the programme gives
// them, and the SoD-10 and SoD-11 checks state pass or fail only
// (R-CF-03).

import { isBool, isId, isStateTag, isText, list, oneOf, record, type Guard, type StateTag } from "../reviewer/kit.js";

/** One P-09 knock-out criterion, in P-09 order. */
export interface KnockOutCriterion {
  readonly id: string;
  readonly text: string;
}

/** One proposal of the call, as "Proposal" plus its id, its state and its title. */
export interface ProposalRow {
  readonly proposal: string;
  readonly state: StateTag;
  readonly title: string;
}

const isProposalRow: Guard<ProposalRow> = record<ProposalRow>({ proposal: isId, state: isStateTag, title: isText });

/** `GetIntakeQueue`: the call's P-09 criteria and its submitted proposals. */
export interface IntakeQueue {
  readonly knock_out: readonly KnockOutCriterion[];
  readonly proposals: readonly ProposalRow[];
}

export const isIntakeQueue: Guard<IntakeQueue> = record<IntakeQueue>({
  knock_out: list(record<KnockOutCriterion>({ id: isId, text: isText })),
  proposals: list(isProposalRow),
});

/**
 * One proposal of the call board: the proposal row and whether its
 * recorded stage 1 close passed. That flag stays true after the proposal
 * moves on, so it is the selection the board counts (R-EV-01, NOTE 3).
 */
export interface BoardRow extends ProposalRow {
  readonly stage1_passed: boolean;
}

/** `GetCallBoard`: the call's proposals in review. */
export const isBoard: Guard<readonly BoardRow[]> = list(
  record<BoardRow>({ proposal: isId, state: isStateTag, title: isText, stage1_passed: isBool }),
);

/** The summary counts of the call board (R-EV-01, NOTE 3, NOTE 6). */
export interface BoardCounts {
  /** Every proposal with a recorded stage 1 pass, whatever its state now. */
  readonly selected: number;
  /** NOT_SELECTED by the stage 1 close. */
  readonly notSelectedStage1: number;
  /** NOT_SELECTED below the stage 2 cut-off, after a stage 1 pass. */
  readonly notSelectedCutOff: number;
  /** Still in STAGE1, waiting for its close. */
  readonly waiting: number;
  /** Whether a selected proposal has moved on from STAGE2. */
  readonly movedOn: boolean;
}

/**
 * The board counts from the recorded stage 1 outcomes. A NOT_SELECTED
 * with a recorded pass fell below the cut-off, and one without fell at
 * the stage 1 close, so the two not-selected counts add up to every
 * NOT_SELECTED row.
 */
export function boardCounts(rows: readonly BoardRow[]): BoardCounts {
  let selected = 0;
  let notSelectedStage1 = 0;
  let notSelectedCutOff = 0;
  let waiting = 0;
  let movedOn = false;
  for (const r of rows) {
    if (r.stage1_passed) {
      selected += 1;
      if (r.state !== "STAGE2") movedOn = true;
    }
    if (r.state === "NOT_SELECTED") {
      if (r.stage1_passed) notSelectedCutOff += 1;
      else notSelectedStage1 += 1;
    }
    if (r.state === "STAGE1") waiting += 1;
  }
  return { selected, notSelectedStage1, notSelectedCutOff, waiting, movedOn };
}

/** A pass or fail outcome, with no reason and no account (R-CF-03). */
export type CheckOutcome = "pass" | "fail";

/** The assignment view of one proposal. */
export interface AssignmentView {
  readonly state: StateTag;
  /** The active reviewer assignments. */
  readonly assigned: readonly { readonly assignment: string; readonly label: string }[];
  /** The committee members the coordinator may assign. */
  readonly candidates: readonly { readonly account: string; readonly label: string }[];
  /** SoD-10 (P-39 organisations) and SoD-11 (P-38 proximity) over the current assignees. */
  readonly checks: { readonly p39: CheckOutcome; readonly proximity: CheckOutcome };
}

const isOutcome = oneOf<CheckOutcome>("pass", "fail");

export const isAssignmentView: Guard<AssignmentView> = record<AssignmentView>({
  state: isStateTag,
  assigned: list(record<{ readonly assignment: string; readonly label: string }>({ assignment: isId, label: isText })),
  candidates: list(record<{ readonly account: string; readonly label: string }>({ account: isId, label: isText })),
  checks: record<{ readonly p39: CheckOutcome; readonly proximity: CheckOutcome }>({
    p39: isOutcome,
    proximity: isOutcome,
  }),
});

/** `ListNotifiableConflicts`: one draft per notifiable conflict (R-CF-04). */
export const isNotifiableList: Guard<readonly { readonly proposal: string }[]> = list(
  record<{ readonly proposal: string }>({ proposal: isId }),
);
