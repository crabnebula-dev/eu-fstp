# ADR-039: The chosen contract template chooses the contract text

Status: Proposed. Drafted 2026-12-22 before its code, as CLAUDE.md asks. Daniel decided the rule on issue 125, question 16, answer a): the contract template a programme picks must choose the contract text now (issue 122). He has not reviewed the details below yet.

The number is the next free one after ADR-038.

## Context

P-29 names a contract instrument and a contract template with its version. The value freezes when a call is published (I-12). R-CT-01 asks for contracts generated from that frozen template and the agreed plan version.

Before this record:

- P-29 took any template id. Nothing checked that a text existed for it.
- One fixed layout served every contract, the open call package and the creator preview. None of them read P-29.
- Each drafted contract recorded template 1, whatever the call had frozen.
- I-49 asks for the full flow-down clause set. Activation checked the programme's list of obligations. The contract itself carried none of the clauses.

The approved text does not exist yet. It has to be aligned with the NLnet agreement and approved by the lawyer. This record covers the wiring only, and adds no legal text.

## Decision

### 1. Known templates

| Topic | Decision |
| --- | --- |
| List | `fstp_domain::contract_template::ContractTemplate`, a closed list. Each entry is one id and one version |
| Entries | `annexe-6-mou` version 1 and version 2 |
| Who adds one | Only a code change, reviewed like any other. Tenants cannot write a contract template |
| Versions | A version names exactly one text, which never changes. A new text gets a new version, and older versions stay |

The list is in the domain because the publication guard, the ledger record and the renderer all need it. ADR-036 section 10 splits the declaration wording the same way.

### 2. The texts

| Topic | Decision |
| --- | --- |
| Where | `crates/fstp-contract/templates/<id>.v<n>.txt`, compiled in with `include_str!`. A test pins the SHA-256 of each file |
| Format | One block per line. `# ` starts a heading, `[clause-name] ` starts a named clause, `// ` starts a comment that is never shown, and any other line is a paragraph. Blank lines separate |
| Slots | A closed list: `{{proposal}}`, `{{currency}}`, `{{amount}}`, `{{plan}}`. A value is inserted once, as text |
| Parser | In-house. It refuses an unknown slot, an unknown or repeated clause name, an unclosed `{{` and a stray `}}`. Fuzz target `contract_template_parse` from the first commit |
| Required clauses | Each version lists the clauses it must carry. Rendering refuses terms that lack one, and names it |

Version 1 is the text shown before this record, byte for byte in the PDF. It requires the recovery clause only.

Version 2 is a skeleton. It requires, by name, the recovery clause, the eight flow-down clauses of I-49, and the clauses `contracts.md` names: licences, hardship contribution, payment mode and reallocation. Each one says that its text is pending legal review. `TODO(legal)`: every clause text.

### 3. Refusing an unknown template

A policy version whose P-29 does not name a known template is refused where it would be stored. `fstp_domain::policy::validate` holds the check, and every path that stores a policy goes through it. Publication checks again, so a policy stored before this rule publishes nothing.

The refusal names P-29 and says that the template is not known. The interface says it in words.

A field left unset still compiles, to a known template, and still fails activation as an unset field.

### 4. Which template governs a contract

The template is the one frozen by the call the proposal was submitted to. A deferred proposal keeps its original call's policy (state machine NOTE 8), so it keeps that call's template too. An amendment uses the same frozen version as the first contract.

The open call package shows the template of its own call. The creator preview shows the template of the draft, or a visible marker while the draft names none or an unknown one.

### 5. The ledger record

`ContractDrafted` records `template` as `{"id", "version"}` instead of a number. The engine refuses a draft that names another template than the governing one, and replay refuses such a record.

The old form does not decode. Contracts drafted before this change do not replay. This relies on the environment reset Daniel chose on issue 125, question 15, so the reset must happen with the deployment of this change.

## Not decided here

- Whether a call may be published while the text of its template is still pending. Nothing refuses it for now.
- Whether the approved text becomes `annexe-6-mou` version 3 or gets its own id.
- Which NLnet agreement the text follows, and what aligned means.

## Consequences

- New: one domain module, one contract module, two text files and one fuzz target. No new crate and no new dependency.
- R-CT-01 holds for the choice of text. I-49 is checked on the rendered contract for a template that requires the clauses, as well as on the programme's list.
- I-12 and I-30 are unchanged. No invariant is weakened.
- An approved text is one new file, one new list entry and its digest.
- A call that froze version 1 keeps a text without named flow-down clauses, since a published call never changes its template.
