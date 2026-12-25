# Contracts

## Instrument

Each programme selects its contract instrument and template version (P-29). The SuperSAFE default is a memorandum of understanding (Annexe 6). The template version is frozen at call publication, so applicants know the terms before submitting.

The platform ships the contract templates (ADR-039, Proposed). Each version of a template names exactly one text, which never changes. A new text gets a new version.

| Template | Version | Text |
| --- | --- | --- |
| `annexe-6-mou` | 1 | One line for every clause, and the recovery clause, all pending legal review |
| `annexe-6-mou` | 2 | Every required clause by name, each pending legal review |

A policy that names a template or version outside this list is refused where it would be stored, and a call on such a policy is not published.

A contract, and each amendment, uses the template that the proposal's original call froze. A deferred proposal keeps it in a later call (`state-machine.md` NOTE 8). The ledger records the template by id and version. A draft or a record that names another template is refused.

## Generation

A contract is generated from the template and the agreed plan version. Generated content includes parties, amount, tasks with their milestones, milestone amounts, deliverables, start dates and due dates, licence obligations (P-26), the hardship clause (P-27) and the payment mode (P-20).

Negotiated changes to template clauses are recorded as a diff against the template, with the person who proposed each change.

NOTE: Each milestone carries a start date as well as a due date (decided 2026-10-25).

## Amount and recipient cap (I-13, I-14)

These rules were decided on 2026-10-25.

- The granted amount equals the effective plan total minus recorded deductions for ineligible costs. Each deduction carries a recorded reason.
- The granted amount lies within P-04, inclusive at both ends.
- The recipient for P-05 is the verified identity of the applicant lead.
- The sum counted against P-05 is the granted amounts plus open reservations. A reservation opens when the amount is determined. Amended totals count.
- At grant closure, the counted amount for the grant drops to its paid total (I-64).
- An edit that lowers P-05 below any recipient's counted sum is refused.

NOTE: P-05 is not frozen. For a published call, the stricter of the publication snapshot and the live value applies (`02-domain/policy-parameters.md` NOTE 7).

## Repeat grants and amendments (I-15)

These rules were decided on 2026-10-25.

- The same applicant means the same verified identity of the applicant lead, across every programme of the tenant.
- Prior deliverables are every deliverable accepted so far under that identity's earlier grants.
- Each prior deliverable is checked against the P-26 of the call that funded it.
- An amendment also needs this grant's accepted deliverables to be recorded as publicly available.
- Under the P-65 option "progress report", a partial claim without public deliverables leaves the record incomplete until the final claim (`02-domain/payment-requests.md`).

## Parties

- Tenant operator signatory: the Contract signatory, an Operations role (`02-domain/roles-and-sod.md`, decided 2026-10-25).
- Applicant lead and, where the programme requires, each team member.
- Guardian, for a minor applicant.

## Signature

The signature level follows P-30. SuperSAFE defaults to qualified electronic signatures, produced through the EUDI Wallet or a qualified trust service provider.

Signers follow a fixed cascade (O-26):

1. Qualified signature through the EUDI Wallet.
2. Remote qualified signature through the tenant's qualified trust service provider (P-49).
3. Advanced signature, approved by the programme manager with the reason recorded on the contract.

The third step exists for signers who cannot use either qualified route, for example some applicants outside the EU, which the Annexe permits in section 4.

Signature validation covers the certificate chain against the EU trusted lists and revocation status at signing time. Parsing uses allowlisted crates and the validation procedure is in-house (ADR-001). Signatures are created in the signer's wallet or at a qualified trust service provider, never by the platform.

## Declaration at signature

The applicant lead makes the applicant declaration of R-SB-05 again before signing: not excluded, not under EU sanctions, not double funded, and the information given is correct. The SuperSAFE MoU repeats the same declaration.

- The lead confirms the declaration on the contract page, for the version shown.
- The confirmation names that contract and version, and the digest of its revision 0, which `Send` froze (I-30). It records the wording version confirmed.
- The server sends the text and version of the submission declaration to a lead who still has to sign, and takes no other version (ADR-036 section 10). Replay takes any known version and refuses others.
- A lead signature without a confirmation bound to the version being signed is refused. Confirming for one version does not carry over to a later one.
- Other parties do not declare. The guardian of a minor signs without a declaration of their own.
- The rule covers every lead signature, whatever rules version the call froze. A lead whose call required no declaration at submission makes it here for the first time.
- The declaration and the signature are one ledger entry. Replay refuses an entry that holds the declaration without its signature.
- Signatures recorded before this rule replay unchanged. No confirmation is invented for them.

TODO(legal): the approved declaration wording replaces the pending text, under a new wording version.

## Recovery after a false declaration

Every contract carries a clause that lets the tenant operator recover the grant when the applicant declaration proves false. Generation refuses terms that lack the clause, the way I-49 requires the flow-down clauses.

TODO(legal): the clause wording comes from legal review. Until then the contract shows the clause with its text marked as pending.

## States

| State | Meaning |
| --- | --- |
| DRAFTED | Generated, under negotiation |
| SENT | Final version sent for signature |
| SIGNED_BY_GRANTEE | All grantee-side parties signed |
| EFFECTIVE | Countersigned. Proposal moves to GRANTED |
| AMENDMENT_PENDING | New version drafted, not yet signed by all parties |
| SUPERSEDED | Replaced by a signed amendment |
| TERMINATED | Ended early, reason recorded |

## Rules

- A signed version is immutable. Its content hash is in the audit log (I-30).
- An amendment is a new version signed by all parties. IRC review follows P-14.
- Amendments run as a separate workflow. The proposal state does not change while an amendment is pending (decided 2026-10-25).
- The programme manager decides whether a P-14 exemption applies. A total named in P-14 means the amended contract total (decided 2026-10-25).
- An amended total counts against P-05, as set out in "Amount and recipient cap".
- Contract terms are the source for timeline events (`03-architecture/notifications.md`). An amendment recomputes the affected events.
- The grantee can decline at any point before signature (R-NG-04).
- A contract terminated before any party signs keeps its generated draft PDF. At termination it is sealed with the tenant's seal (P-47), the reason is recorded, and its hash enters the audit log (I-30). It is labelled a sealed draft, never a signed contract, and is kept as long as a signed one (P-41) (decided by Daniel 2026-11-01).

## Horizon Europe flow-down clauses (I-49)

Under the Horizon Europe profile, every contract includes clauses that pass on to the recipient the obligations of the grant agreement on:

- conflict of interests (Article 12),
- confidentiality and security (Article 13),
- ethics and values (Article 14),
- visibility of EU funding (Article 17.2),
- specific rules for carrying out the action (Article 18),
- information obligations (Article 19),
- record-keeping (Article 20),
- access rights for the granting authority, OLAF, the European Court of Auditors and other Article 25 bodies.

Clause wording comes from the signed grant agreement and legal review, never from the platform's defaults. Milestones must fall within the action duration (I-46) and reference the closed activity list (I-47).

## Reallocation clause

Where P-66 is enabled, the contract permits moving amounts between milestones of the same task with approval, without amending the contract (`payment-requests.md`).
