//! Pure domain core of the FSTP platform, without findings.
//!
//! The crate holds the domain model: ids and time, the policy engine,
//! programmes and calls, roles and separation of duties, and assignments and
//! conflicts. It also holds proposals and plans, scoring, decisions, grants,
//! the payments seam, visibility and the identity vault query types. The
//! pure `queries`, `decide`, `apply` and `due` functions live here too, with
//! their codecs (`docs/handoff/m2-design.md`).
//!
//! The crate does no I/O and never reads a clock. It has no dependency path
//! to `fstp-findings` or `fstp-engine` (I-10), which `tools/deps-check`
//! enforces.
//!
//! Status: interface from milestone M2 step W1c. The interface modules hold
//! ids, time, refusals, commands, records, vault queries, the projection,
//! the transition and actor tables and the parameter catalogue. The engine
//! is a fixed dispatcher. It runs the checks every command shares, then calls
//! the lane module that owns the command. Each lane fills only the modules
//! it owns (design section 10). Since step W5 integration every lane has
//! landed, and no well-formed command reaches a `NotImplemented` refusal.
//! The `NotImplemented` variants stay for wire compatibility of the codec.

#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss,
    clippy::arithmetic_side_effects
)]

// Interface modules, owned by lane W1c.
pub mod command;
pub mod engine;
pub mod id;
pub mod oracle;
pub mod record;
pub mod refusal;
pub mod rules;
pub mod state;
pub mod time;

// L-POL.
pub mod policy;
pub mod programme;

// L-SOD.
pub mod roles;

// L-SCORE.
pub mod scoring;

// L-CODEC.
pub mod codec;

// L-REV.
pub mod assignment;
pub mod visibility;

// L-LIFE.
pub mod decision;
pub mod proposal;

// ADR-039: the contract templates P-29 may name.
pub mod contract_template;

// L-MONEY.
pub mod amendment;
pub mod grant;
pub mod payment;

// M12 lane L12-I37: calibration consent.
pub mod calibration;

// M9 lane P1: grantee choices for the public pages.
pub mod publicity;

// ADR-023: the FSTP coordinator unmasks a party of their programme (I-17).
pub mod unmask;

// Lane m9/answers: the reporting periods of a programme (P-57).
pub mod reporting;

// Lane m5/retention: the end of the funder retention period (P-41).
pub mod retention;

// M3 lane W2c: read-only accessors for the cell (M3 design section 0.5).
pub mod view;

pub use command::{Actor, Command, CommandKind, Ctx, SystemCause, Via};
pub use contract_template::ContractTemplate;
pub use engine::{
    FoldError, apply, decide, decide_creator_save, due, queries, queries_creator_save, replay,
    stage1_ready,
};
pub use oracle::{Answer, Answers, OracleDown, Query, QueryKind};
pub use record::{Record, RulesVersion};
pub use refusal::{Refusal, RefusalDetail, RefusalReason, RuleRef};
pub use rules::{ACTOR_RULES, CATALOGUE, Row, StateTag, TRANSITIONS};
pub use state::State;
