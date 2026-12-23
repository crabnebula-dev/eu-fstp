# Payment requests

## Plan structure

A grant plan is a list of tasks. Each task holds milestones, and each milestone has an amount. A task's amount is the sum of its milestones. The contract total is the sum of its tasks (`02-domain/contracts.md`).

## Balances

For every milestone the platform keeps:

| Figure | Meaning |
| --- | --- |
| Amount | Milestone amount in the effective contract version |
| Paid | Sum of released lines |
| Pending | Sum of requested lines in requests not yet released, rejected or withdrawn |
| Available | Amount minus paid minus pending |

Tasks show the same figures as sums over their milestones.

Amounts follow `../docs/adr/ADR-006-money-representation.md`. In records and exports they are decimal strings in the currency's fixed scale, for example EUR `"1234.50"`. PostgreSQL stores them as `numeric` at that scale. The domain holds them as integer minor units, which is cents for EUR.

## Flow

A payment request has one or more lines. Each line references one milestone of the grant and carries:

- the requested amount, above zero and at most the milestone's available balance,
- deliverable evidence: public location, release or commit identifier, licence identifier (SPDX),
- a short progress or delivery report for that milestone.

One request can cover milestones across several tasks. A milestone can be claimed over several requests until its amount is used up.

Hardship contributions use the same flow with request type "hardship" and evidence held in the vault.

## Request form

- Tasks are listed in plan order, each with its available and total amount.
- Each milestone row shows its available amount and an input for the requested amount.
- A control on each row fills the input with the full available amount.
- Fully paid milestones stay visible with their original amount, and their input is disabled.
- Milestones with pending lines show the pending amount, so grantees can see what is already in review.
- The form shows the running request total before submission.
- Inputs above the available amount are rejected in the form and again on the server.

## Line review

Assigned reviewers decide per line. They can approve the requested amount, approve a lower amount with a recorded reason, or reject the line with a reason. The released amount of a request is the sum of its approved lines.

The difference between a requested and an approved amount returns to the milestone's available balance.

## Deliverable acceptance

The FSTP committee accepts the deliverables of each milestone a request claims. This is separate from the amount decision on the lines (decided 2026-12-16). For this step, the committee is the assigned reviewers of the grant.

Each programme decides whether it has this review (decided by Daniel on 2026-12-21, issue #125, question 11). P-80 is the number of acceptances a milestone needs, 1 by default. Under a P-80 of 0 there is no committee review:

- No outcome is asked for or recorded, and the request goes to the FSTP coordinator once its lines are decided.
- A rejection recorded before P-80 was set to 0 still blocks approval (I-98).
- The grantee and the staff see that the programme asks for no committee review. A milestone nobody reviewed is never shown as accepted.

The rest of this section applies when P-80 is at least 1.

- An assigned reviewer records one outcome per milestone of the request: accepted, changes requested with a reason, or rejected with a reason.
- Each reviewer records at most one outcome per milestone of a request.
- The outcome covers the evidence the request carries for that milestone, as its snapshots record it. An acceptance needs the passed acceptance checks and their snapshot (I-32).
- Outcomes are recorded while the request is UNDER_REVIEW or ACCEPTED.
- The deliverables of a milestone are accepted in a request once P-80 distinct assigned reviewers accepted them and none rejected them. No further outcome is recorded on that milestone of the request.
- Changes requested returns the request to CHANGES_REQUESTED. The grantee resubmits as for any returned request.
- A rejection is final for that milestone of the request, and the request cannot be approved for payment. The grantee can withdraw it and submit a new request. The programme manager can close it with a recorded reason.
- A new request on the same milestone needs its own acceptance. Acceptance in one request never carries over to another.
- A milestone whose lines in the request were all approved at zero needs no acceptance.
- Finance approval follows accepted deliverables (I-98). The committee members who accepted the deliverables neither approve nor release the payment (SoD-19).
- The grantee sees each outcome and its reason on the platform. A notification about it says only that the request changed (I-27).
- The reason is free text written by a reviewer, and it may name a bank detail. The grantee's team reads it on the web only. An agent reads the milestone and the outcome, never the reason (I-86).
- The reason is read from the text store, so it ends with its erasure. The outcome stays. When the store cannot give the text for now, the grantee's team is told that the reason could not be loaded, and can try again.
- An outcome the platform can no longer show is named as missing. It is never shown as open.

NOTE: The I-15 record is unchanged. A milestone with a line approved above zero still needs a recorded deliverable under P-26.

## Milestone acceptance

The coordinating organisation accepts the milestones of a request after the committee, and before finance approves the payment. An FSTP coordinator records this acceptance against the acceptance criteria of the grant's contract (decided at the FSTP discussion of 2026-12-16).

- The FSTP coordinator accepts once the request is ACCEPTED and its deliverables meet I-98. One acceptance covers every milestone the request claims.
- An FSTP coordinator with a declared or detected conflict on the proposal does not accept its milestones (I-03, decided 2026-12-22). Another FSTP coordinator of the programme accepts them.
- The FSTP coordinator of the programme opens every payment request of a grant in execution with its evidence, read only and on the web only (decided by Daniel on 2026-12-21, issue #125, question 10). The view holds no bank detail and no identity attribute. A declared or detected conflict on the proposal refuses it (I-03).
- The acceptance judges the committee's quorum under the P-80 in force at that instant. A P-80 raised earlier sends the request back to the committee for the missing acceptances. A P-80 set to 0 earlier means that no acceptance is missing. One changed later does not touch the request (I-98).
- The acceptance records who accepted and when. It is the milestone log of the request.
- Once the milestones are accepted, the committee records no further outcome on the request's deliverables.
- The FSTP coordinator who accepts has not decided a line or accepted deliverables of the request. They are neither its finance approver nor its payment releaser (SoD-20).
- Finance approval follows the milestone acceptance (I-99). Finance then approves the payment, a different person releases it (I-05), and finance confirms it as paid.
- When the coordinator cannot accept, the request stays ACCEPTED. The grantee can withdraw it.

## Automated checks

Before human review, the platform checks:

- each deliverable location is publicly reachable without authentication,
- the detected licence is in P-26,
- each line is at most its milestone's available balance (I-58), and the request fits the contract total (I-31),
- the evidence requirements in P-34 are met.

On submission and again on acceptance, the platform records an evidence snapshot: identifiers, content hashes and retrieval time. A later licence change or deletion upstream does not alter the recorded evidence (TH-24).

LLM findings may compare deliverables with the promised scope. They are advisory (I-10).

## States

| State | Actor | Meaning |
| --- | --- | --- |
| DRAFT | Grantee | Being prepared |
| SUBMITTED | Grantee | Submitted for checks |
| CHECKS_FAILED | System | Returned with failed checks listed |
| UNDER_REVIEW | Assigned reviewer | Technical acceptance in progress |
| CHANGES_REQUESTED | Assigned reviewer | Returned with requested changes, on the lines from UNDER_REVIEW or on the deliverables from UNDER_REVIEW or ACCEPTED |
| ACCEPTED | Assigned reviewer | Every line approved in full or in part, or rejected, with at least one approved line |
| PAYMENT_APPROVED | Finance approver | Approved for payment, once the deliverables behind every approved line meet I-98 and the FSTP coordinator accepted the milestones (I-99) |
| RELEASED | Payment releaser | Exported (record-only) or instructed (execution) |
| PAID | System or finance | Payment confirmed |
| REJECTED | Assigned reviewer | Every line rejected, with reasons |
| WITHDRAWN | Grantee | Withdrawn before release; pending amounts return to available |
| CLOSED | Programme manager | Closed with a recorded reason while waiting in CHECKS_FAILED or CHANGES_REQUESTED, or while UNDER_REVIEW or ACCEPTED with rejected deliverables; pending amounts return to available |

## Rules

- Acceptance requires passed checks and recorded snapshots (I-32).
- Finance approval needs accepted deliverables for every line approved above zero, unless P-80 is 0, and no rejected deliverables in the request (I-98).
- Approver and releaser are different persons (I-05).
- The committee members who accepted the deliverables of a request are neither its finance approver nor its payment releaser (SoD-19).
- Finance approval needs the FSTP coordinator's acceptance of the request's milestones (I-99).
- The FSTP coordinator who accepted the milestones of a request decided none of its lines or deliverables, and is neither its finance approver nor its payment releaser (SoD-20).
- Released totals never exceed the contract amount (I-31).
- A change of bank details blocks release until re-verification completes and P-36 elapses (I-33).
- The change is notified to the previously verified email address and contact channels, with a way to dispute it during the hold. A dispute freezes payments and alerts the finance approver.
- Accepted deliverables feed the I-15 record used for repeat grants and amendments (`02-domain/contracts.md`).

NOTE: For I-05, the payment releaser is a different person from every assigned reviewer who approved a line of the request, and from the finance approver (SoD-04). This satisfies R-EX-04, SoD-04 and the roles table at once (decided 2026-10-25).

## Milestone closure

COMPLETED needs every milestone closed and every payment request in a terminal state (`02-domain/state-machine.md` NOTE 12). These rules were decided on 2026-10-25 (O-51).

- The programme manager closes a milestone explicitly, with a recorded reason. No timer or balance closes it.
- A milestone can close without being fully paid, since P-67 releases unclaimed balances at grant end.
- PAID, REJECTED, WITHDRAWN and CLOSED are terminal.
- CHECKS_FAILED and CHANGES_REQUESTED stay open while the grantee can respond. The programme manager can close such a request, with a recorded reason, which makes it CLOSED.
- A request in UNDER_REVIEW or ACCEPTED with rejected deliverables cannot reach payment. The programme manager can close it the same way (decided 2026-12-16).

## Legal nature

Payment records, contract templates, messages and exports use the legal nature set by the funder's instrument (P-44). The platform holds no default terminology of its own. For SuperSAFE, the Annexe "donation" wording in section 5 should be aligned with the grant wording elsewhere (O-23).

## Rules for lines

- **I-58** For every milestone, paid plus pending never exceeds the milestone amount.
- **I-59** Every line references a milestone of the same grant in its effective contract version.
- **I-60** An approved line amount never exceeds the requested amount. A lower approval carries a recorded reason.
- **I-61** An amendment never sets a milestone amount below its paid plus pending amount.
- **I-98** A request is approved for payment only if, for every milestone with a line approved above zero, P-80 distinct assigned reviewers accepted its deliverables in that request, and no milestone of the request has rejected deliverables, whatever its line amounts. The quorum is judged when the FSTP coordinator accepts the milestones, under the P-80 in force at that instant. A later P-80 does not change that judgement, since the committee records no outcome after it. A programme that sets P-80 to 0 has no committee review, and its requests need no deliverable acceptance. A recorded rejection still blocks approval.
- **I-99** A request is approved for payment only if an FSTP coordinator accepted its milestones after its deliverables met I-98.

## Evidence for partial claims (P-65)

Each programme chooses one of two options:

- **Public deliverables:** every line, partial or final, carries public deliverables under an accepted licence.
- **Progress report:** partial lines carry a progress report, and public deliverables are required on the line that brings the milestone to fully claimed.
- **I-62** The line that brings a milestone to fully claimed always carries public deliverables under a licence in P-26, whatever P-65 says.

NOTE: SuperSAFE uses public deliverables, which matches payment upon delivery in Annexe section 5 and keeps the I-15 record complete for repeat grants.

NOTE: Under the progress report option, a partial claim without public deliverables leaves the public deliverable record incomplete until the final claim on that milestone (decided 2026-10-25).

## Reallocation within a task (P-66)

A grantee can ask to move an amount from one milestone to another in the same task.

- An assigned reviewer approves or refuses, with a reason. The grantee cannot approve their own reallocation.
- **I-63** A reallocation never changes a task's total, never moves money between tasks, and never leaves a source milestone below its paid plus pending amount.
- Approved reallocations are recorded against the signed contract version. The effective plan is the signed contract plus approved reallocations, and balances follow the effective plan.
- A reallocation is not a contract amendment and needs no IRC review. Moves between tasks, and changes to the contract total, remain amendments (P-14).
- The contract template carries a clause permitting reallocation within a task, so the signed text covers it.
- Reallocations appear in the audit file per call.

## Unclaimed balances at grant end (P-67)

When a grant reaches COMPLETED or TERMINATED, each milestone's unclaimed balance is released.

- Under "return to FSTP budget", the balance returns to the action's FSTP budget and can fund later calls, within the action duration (I-46).
- Under "lapse", the balance is recorded as unspent and reported as such.
- **I-64** At grant closure, committed amounts for the grant drop to its paid total, so I-45 counts only what was actually paid.

NOTE: Returning balances to the FSTP budget keeps them within the FSTP cost category. Moving them to any other cost category normally needs an amendment of the grant agreement (AGA Article 5.5).
