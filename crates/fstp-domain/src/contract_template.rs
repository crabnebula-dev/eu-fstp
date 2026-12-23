//! The contract templates the platform knows (P-29, R-CT-01, ADR-039).
//!
//! P-29 names a template by id and version, and freezes when a call is
//! published (I-12). This module lists the pairs that have a text, reads
//! one from a P-29 value, and gives the one that governs a call or a
//! proposal. The texts are in `fstp_contract::template`, the way
//! [`crate::proposal::DeclarationWording`] and its texts are split.

use fstp_json::Value;

use crate::id::{CallId, ProposalId};
use crate::policy::{FrozenPolicy, OpaqueValue, ParamId};
use crate::state::State;

/// A contract template at one version. A version names exactly one text,
/// so a changed text needs a new entry, and no entry is ever removed:
/// published calls and ledger records name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractTemplate {
    /// `annexe-6-mou` version 1: the layout with one line for every clause.
    Annexe6MouV1,
    /// `annexe-6-mou` version 2: each required clause by name, with its
    /// text pending legal review.
    Annexe6MouV2,
}

impl ContractTemplate {
    /// Every known template, oldest version first.
    pub const KNOWN: &'static [ContractTemplate] = &[
        ContractTemplate::Annexe6MouV1,
        ContractTemplate::Annexe6MouV2,
    ];

    /// The template a P-29 gap compiles to. A gap fails activation, so no
    /// call ever publishes on it.
    pub const PLACEHOLDER: ContractTemplate = ContractTemplate::Annexe6MouV2;

    /// The id P-29 names.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            ContractTemplate::Annexe6MouV1 | ContractTemplate::Annexe6MouV2 => "annexe-6-mou",
        }
    }

    /// The version P-29 names.
    #[must_use]
    pub const fn version(self) -> u16 {
        match self {
            ContractTemplate::Annexe6MouV1 => 1,
            ContractTemplate::Annexe6MouV2 => 2,
        }
    }

    /// The known template `id` at `version`.
    #[must_use]
    pub fn find(id: &str, version: u64) -> Option<ContractTemplate> {
        ContractTemplate::KNOWN
            .iter()
            .copied()
            .find(|t| t.id() == id && u64::from(t.version()) == version)
    }

    /// The template of a P-29 value, `{"instrument": token, "template":
    /// {"id": token, "version": n}}` as `fstp-programme` records it.
    /// `None` when it does not read or names no known template.
    #[must_use]
    pub fn of_p29(value: &OpaqueValue) -> Option<ContractTemplate> {
        let v = fstp_json::parse_str(value.as_str()).ok()?;
        let t = v.as_object()?.get("template")?.as_object()?;
        ContractTemplate::find(
            t.get("id").and_then(Value::as_str)?,
            t.get("version").and_then(Value::as_u64)?,
        )
    }
}

/// The template `call` froze at publication (I-12). `None` while the call
/// is unpublished, and for a call whose P-29 names no known template.
#[must_use]
pub fn of_call(state: &State, call: CallId) -> Option<ContractTemplate> {
    crate::policy::frozen_policy(state, call)
        .map(FrozenPolicy::values)
        .and_then(|v| v.opaque.get(&ParamId::P29))
        .and_then(ContractTemplate::of_p29)
}

/// The template that governs the contracts of `proposal`: the one frozen
/// by the call it was submitted to, also after a deferral moved it to a
/// later call (`state-machine.md` NOTE 8).
#[must_use]
pub fn of_proposal(state: &State, proposal: ProposalId) -> Option<ContractTemplate> {
    crate::proposal::draft::proposal_call(state, proposal).and_then(|c| of_call(state, c))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    fn p29(json: &str) -> OpaqueValue {
        OpaqueValue::from_value(&fstp_json::parse_str(json).unwrap()).unwrap()
    }

    /// R-CT-01: each known template reads back from its own P-29 value,
    /// and no two share an id and version.
    #[test]
    fn r_ct_01_every_known_template_reads_from_its_p29() {
        for t in ContractTemplate::KNOWN {
            let v = p29(&format!(
                r#"{{"instrument":"mou","template":{{"id":"{}","version":{}}}}}"#,
                t.id(),
                t.version()
            ));
            assert_eq!(ContractTemplate::of_p29(&v), Some(*t));
        }
        assert!(ContractTemplate::KNOWN.contains(&ContractTemplate::PLACEHOLDER));
    }

    /// R-CT-01: an unknown id, an unknown version and a value of another
    /// shape name no template.
    #[test]
    fn r_ct_01_an_unknown_or_unreadable_p29_names_no_template() {
        for bad in [
            r#"{"instrument":"mou","template":{"id":"annexe-7","version":1}}"#,
            r#"{"instrument":"mou","template":{"id":"annexe-6-mou","version":0}}"#,
            r#"{"instrument":"mou","template":{"id":"annexe-6-mou","version":3}}"#,
            r#"{"instrument":"mou","template":{"id":"annexe-6-mou","version":65537}}"#,
            r#"{"instrument":"mou","template":{"id":"annexe-6-mou","version":"1"}}"#,
            r#"{"instrument":"mou","template":{"id":"annexe-6-mou"}}"#,
            r#"{"instrument":"mou"}"#,
            r#""annexe-6-mou""#,
            "{}",
        ] {
            assert_eq!(ContractTemplate::of_p29(&p29(bad)), None, "{bad}");
        }
    }
}
