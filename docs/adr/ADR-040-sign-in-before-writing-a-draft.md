# ADR-040: Sign in before writing a draft

Status: Proposed, 2026-12-24. David decided on 2026-12-23 to drop the draft without an account. Daniel approved it on Zulip on 2026-12-24. The ADR text waits for Daniel's acceptance. It supersedes ADR-032 in part.

The number is the next free one. ADR-039 is taken by the contract templates branch.

## Context

ADR-032 let a person start a draft for an open call without an account. The draft was kept under a secret resume link and claimed into an account at registration.

David decided on 2026-12-23 that an applicant signs in before writing. A signed-in applicant lets the consortium follow up on unfinished applications. The public call page therefore drops "Start writing now, no account needed".

Daniel approved this on Zulip on 2026-12-24, verbatim:

> "should probably go away, sounds fine to me"

ADR-032 also holds a second decision: "Email only, passkey optional" (ADR-032, "Decided by Daniel, 2026-11-22", item 1, and its two closed open points). That decision is not changed here. ADR-008 and `authentication.md` keep citing ADR-032 for it.

## Invariant check

No invariant mentions the draft without an account, and none is weakened.

- Every draft is now a proposal in DRAFT from its creation, made by `CreateDraft` of a signed-in account. Its guards (SoD-01, SoD-03, SoD-05, SoD-06, I-06, I-36) run at creation, as for every draft before.
- The Receiving binding rule of `roles-and-sod.md` holds as before.
- I-21 and R-NF-02 have less to cover: no draft text is held under a bearer secret.
- I-77 is untouched. Email-only registration stays as ADR-032 built it.
- The pre-check account cap (P-23, TH-29) now covers every draft, with no exception.

## Decision

| Topic | Decision | Basis |
| --- | --- | --- |
| Drafts | Only a signed-in account starts a draft, through `proposal.create`. No route stores draft text without a session | R-SB-06 as amended |
| Removed routes | `POST /auth/drafts`, `/auth/drafts/open`, `/auth/drafts/save`, `/auth/drafts/discard`, and the page `GET /auth/draft`. Each now answers as an unknown path | David 2026-12-23 |
| Removed operation | `proposal.claim_draft` (`POST /proposals/{proposal}/claim`) and the page `/app/calls/{call}/claim` | As above |
| Removed rate limits | The draft start limits per peer and per cell, and the per-peer write limit | ADR-032 values, no longer needed |
| Removed sweep | `fstp_cell::tasks::drafts`. Nothing writes the table any more | As above |
| Removed fuzz targets | `anon_draft_body_decode` and `anon_draft_decode`. Their parsers are deleted | TH-26, TH-75 |
| Public call page | "Sign in to apply" and "Create an account" only. Both name the call's page in `?next=/app/calls/<id>`, to return there after sign-in or registration within the limits of the next row | Lead capture |
| Return path | Sign-in follows `next` at once after a passkey. Sign-up and email-link sign-in keep it in local storage across the email step, and the page of the emailed link lands on it. The links between the sign-in and sign-up pages carry it on. The return is a convenience and is not guaranteed. Another browser, blocked storage and account recovery lead to the home page. One browser keeps one path, so two email steps open at once can land on the other call or the home page. It is followed only when it is a plain same-origin path below `/app/` (`web/src/auth/next.ts`). Every other value lands on the home page | No open redirect |
| Table | `workspace.anonymous_drafts` stays until a later change drops it with app migration 0016. Migration 0013 stays, since migrations are forward-only. Rows are dropped once a count on each pilot cell shows none are live (David, 2026-12-24) | `fstp-migrate` ledger |
| Email-only registration | Unchanged (ADR-032, decision 1) | Daniel 2026-11-22 |

## Consequences

- An applicant creates an account, or signs in, before typing anything.
- A resume link saved before this change no longer opens. The draft text it held is not reachable, and no address was ever collected to tell its writer.
- Rows already in `workspace.anonymous_drafts` hold sealed form text, a token digest, a call id and times. They carry no identity data. Until the table is dropped, nothing reads or sweeps them.
- Backups taken before the drop keep those sealed rows until backup retention removes them (ADR-026, row "Not covered").
- TH-79 and TH-80 are withdrawn. Their identifiers stay reserved.

## Record

| Item | Value | Recorded |
| --- | --- | --- |
| Third-party crates added | None | 2026-12-24 |
| Spec changes | R-SB-06 amended; the pre-check line on anonymous drafts removed; TH-75 trimmed; TH-79 and TH-80 withdrawn | 2026-12-24 |
| Regression tests | `r_sb_06_draft_routes_without_a_session_are_gone` (`fstp-cell`), `r_sb_06_claim_draft_is_no_operation` (`fstp-access`), `r_sb_06_public_call_page_offers_sign_in_and_signup_only` (`fstp-public`), `r_sb_06_signup_returns_to_the_named_page` and `r_sb_06_email_link_sign_in_returns_to_the_call` (web) | 2026-12-24 |
| Table drop | Left to a later change: app migration `0016_drop_anonymous_drafts.sql` | 2026-12-24 |
