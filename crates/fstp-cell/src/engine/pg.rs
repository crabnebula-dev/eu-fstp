//! The engine's store over `fstp_pgstore::PgRecordStore` (design sections
//! 5.3 and 7.2, ADR-007, ADR-010, I-23, I-24, I-78).
//!
//! [`PgCellStore`] is the [`CellStore`] of a serving cell. It runs every
//! append through `PgRecordStore::append_committed`, the protocol of
//! design section 5.3 with the prepare, receipt and commit tail of section
//! 7.2, and reports the chain link and the witness receipt of the commit.
//! The vault acknowledgement names that link (NOTE 4).
//!
//! The driver's side effects carry ids only. [`side_effects`] finds the
//! record of each in the batch, so every `auth_log` row names the entry of
//! the record it belongs to:
//!
//! - The consumed step-up is keyed by its challenge id, which is the
//!   step-up id end to end (`fstp_cell_core::stepup_id`). Its row names the
//!   entry of the batch's `StepUpConsumed` record.
//! - Each ended session is one `auth_log.session_end` row, which names the
//!   entry of its `SessionEnded` record. Its cause names a disabled passkey
//!   when the batch flagged one (ADR-008, R-LG-04), and is "ended by a
//!   record" otherwise.
//! - Each message an `EventFired` record lists is one sealed `ops.outbox`
//!   row, with the body the driver rendered for it (M6 design section 3.1).
//!
//! A replayed step-up or a second end of one session violates a primary
//! key, and the whole append aborts. A stale step-up at the commit instant
//! is refused by the store's own clock. Both refuse as [`CellAppendError`]
//! and commit nothing.

use std::sync::Arc;

use fstp_audit::anchorer::PrepareWitness;
use fstp_cell_core::CellRecord;
use fstp_cell_core::driver::ReceiptRef;
use fstp_ledger::{AppendError, AsyncRecordStore, Entry, Seq, StoreError};
use fstp_pgstore::{
    AnchorSigner, AppendFault, DecodeError, LedgerKeys, OutboxKeys, PgRecordStore, Pool,
    SessionEnd, StepUpUse, StoreFault,
};
use fstp_rt::Runtime;

use super::{AppendRequest, CellAppendError, CellStore, Committed, StoredCommit};

/// The decoder `fstp-cell` passes to `PgRecordStore` (design section 5.3):
/// `fstp_cell_core::record_from_canonical_at`, with its refusal as the
/// store's typed decode error. No refusal quotes the record.
///
/// # Errors
///
/// [`DecodeError::Record`] for a schema version outside the cell's
/// published versions, or text that is not one cell record.
pub fn decode_cell_record(canonical: &[u8], schema: u16) -> Result<CellRecord, DecodeError> {
    fstp_cell_core::record_from_canonical_at(canonical, schema)
        .map_err(|_| DecodeError::Record("a cell record that does not decode at its schema"))
}

/// The record store of a cell over its writer role, as the engine reaches
/// it (design section 5.3).
pub struct PgCellStore<R: Runtime, W> {
    inner: PgRecordStore<R, CellRecord, W>,
    /// The pinned restore declaration keys of a SaaS control plane (ADR-012
    /// record of lane m10/saas-declare). Empty for a self-hosted cell.
    declaration_keys: Vec<Vec<u8>>,
}

impl<R: Runtime, W: PrepareWitness> std::fmt::Debug for PgCellStore<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgCellStore")
            .field("cell", &self.inner.cell())
            .finish_non_exhaustive()
    }
}

impl<R: Runtime, W: PrepareWitness> PgCellStore<R, W> {
    /// The store of the cell of `pool`, which must serve the writer role,
    /// with the cell's record decoder ([`decode_cell_record`]). The other
    /// arguments are those of `PgRecordStore::new`.
    ///
    /// # Errors
    ///
    /// `PgRecordStore::new`'s refusal: a pool of another role, an empty
    /// witness pin set, or a pinned key that is not a composite key.
    pub fn new(
        pool: Pool<R>,
        keys: Arc<LedgerKeys>,
        signer: Arc<dyn AnchorSigner>,
        witness: W,
        witness_keys: Vec<Vec<u8>>,
        outbox_keys: Arc<dyn OutboxKeys>,
    ) -> Result<PgCellStore<R, W>, StoreFault> {
        let inner = PgRecordStore::new(
            pool,
            keys,
            signer,
            witness,
            witness_keys,
            outbox_keys,
            decode_cell_record,
        )?;
        Ok(PgCellStore::from_store(inner))
    }

    /// A cell store over `inner`, a record store built with
    /// [`decode_cell_record`] or a decoder with the same results.
    pub fn from_store(inner: PgRecordStore<R, CellRecord, W>) -> PgCellStore<R, W> {
        PgCellStore {
            inner,
            declaration_keys: Vec::new(),
        }
    }

    /// The store with `keys` as its pinned restore declaration keys
    /// (ADR-012 record of lane m10/saas-declare). The start-up
    /// verification then requires each declaration to carry a statement
    /// under one of them.
    #[must_use]
    pub fn with_declaration_keys(mut self, keys: Vec<Vec<u8>>) -> PgCellStore<R, W> {
        self.declaration_keys = keys;
        self
    }

    /// The pinned restore declaration keys.
    pub fn declaration_keys(&self) -> &[Vec<u8>] {
        &self.declaration_keys
    }

    /// The record store.
    pub fn inner(&self) -> &PgRecordStore<R, CellRecord, W> {
        &self.inner
    }

    /// The record store, mutably, for the start-up resolution of an open
    /// prepare (`PgRecordStore::resolve_in_doubt`).
    pub fn inner_mut(&mut self) -> &mut PgRecordStore<R, CellRecord, W> {
        &mut self.inner
    }

    /// The record store, for a restart.
    pub fn into_inner(self) -> PgRecordStore<R, CellRecord, W> {
        self.inner
    }
}

/// The store's side effects of the driver's append `req` (design section
/// 5.3 step 6), each with the index of its record in the batch.
///
/// The driver's consumed step-up must be exactly the batch's
/// `StepUpConsumed` records: none when it names none, and else one, of
/// the same id. Each ended session names its `SessionEnded` record, and
/// the driver's list of ended sessions must be exactly those records. A
/// batch that breaks either rule is refused before any row is written,
/// since it would leave an `auth_log` row without its record or a record
/// without its row. So no `StepUpConsumed` record commits without the
/// `auth_log.stepup_consumed` primary key behind it (design section 4.2).
///
/// # Errors
///
/// [`StoreError::Unavailable`] as a ledger refusal for a batch that breaks
/// the rules above.
pub fn side_effects(req: &AppendRequest) -> Result<fstp_pgstore::SideEffects, CellAppendError> {
    let refuse = || CellAppendError::Ledger(AppendError::Store(StoreError::Unavailable));
    let consumed: Vec<(usize, [u8; 16])> = req
        .batch
        .iter()
        .enumerate()
        .filter_map(|(record, r)| match r {
            CellRecord::Auth(fstp_auth::AuthRecord::StepUpConsumed { id }) => Some((record, *id)),
            _ => None,
        })
        .collect();
    let stepup_consumed = match (req.side.stepup_consumed, consumed.as_slice()) {
        (None, []) => None,
        (Some(id), [(record, c)]) if *c == id => Some(StepUpUse {
            challenge: id,
            record: *record,
        }),
        _ => return Err(refuse()),
    };
    // ADR-008, issue 6 L10, R-LG-04: the sessions the flagging of a passkey
    // ends name the disabled passkey as their cause. Its batch holds the
    // `CredentialSuspect` record (`fstp_cell_core::decide`).
    let cause = if req.batch.iter().any(|r| {
        matches!(
            r,
            CellRecord::Auth(fstp_auth::AuthRecord::CredentialSuspect { .. })
        )
    }) {
        fstp_pgstore::SESSION_END_CREDENTIAL_DISABLED
    } else {
        fstp_pgstore::SESSION_END_BY_RECORD
    };
    let sessions_ended: Vec<SessionEnd> = req
        .batch
        .iter()
        .enumerate()
        .filter_map(|(record, r)| match r {
            CellRecord::Auth(fstp_auth::AuthRecord::SessionEnded { session }) => Some(SessionEnd {
                session: *session,
                record,
                cause,
            }),
            _ => None,
        })
        .collect();
    let named: Vec<[u8; 16]> = sessions_ended.iter().map(|s| s.session).collect();
    if named != req.side.sessions_ended {
        return Err(refuse());
    }
    let outbox = outbox_rows(req).ok_or_else(refuse)?;
    Ok(fstp_pgstore::SideEffects {
        stepup_consumed,
        stepup_fresh_until: req.side.stepup_fresh_until,
        sessions_ended,
        outbox,
        // ADR-026: the confirmation names the last entry of the batch.
        pending_confirmed: req
            .side
            .pending_confirmed
            .map(|id| fstp_pgstore::PendingConfirm {
                id,
                record: req.batch.len().saturating_sub(1),
            }),
        events: req.side.audit_events.clone(),
    })
}

/// The `ops.outbox` rows of `req` (M6 design section 3.1): one per
/// message its `EventFired` records list, in batch order, each with the
/// listed id and idempotency key and the body the driver rendered for it.
/// `None` unless the bodies name exactly those messages in that order, so
/// no outbox row commits without the `EventFired` that traces it (I-25)
/// and no fired message lacks its row.
fn outbox_rows(req: &AppendRequest) -> Option<Vec<fstp_pgstore::OutboxRow>> {
    use fstp_cell_core::timeline::{OUTBOX_KIND_EMAIL, TimelineRecord};
    let messages = req.batch.iter().flat_map(|r| match r {
        CellRecord::Timeline(TimelineRecord::EventFired { messages, .. }) => messages.as_slice(),
        _ => &[],
    });
    let mut bodies = req.side.outbox.iter();
    let mut rows = Vec::with_capacity(req.side.outbox.len());
    for m in messages {
        let b = bodies.next().filter(|b| b.outbox == m.outbox)?;
        rows.push(fstp_pgstore::OutboxRow {
            id: m.outbox,
            kind: OUTBOX_KIND_EMAIL,
            idem: m.idem,
            body: b.body.clone(),
        });
    }
    bodies.next().is_none().then_some(rows)
}

/// The log class of an append fault that callers see as an unavailable
/// store, or `None` for a refusal (R-NF-02).
fn append_fault_class(f: &AppendFault) -> Option<&'static str> {
    match f {
        AppendFault::Refused(_)
        | AppendFault::StepUpStale
        | AppendFault::StepUpReplayed
        | AppendFault::PendingConfirmed => None,
        AppendFault::SessionEndReplayed => Some("fault.append.session_end"),
        AppendFault::OutboxDuplicate => Some("fault.append.outbox_duplicate"),
        AppendFault::Unknown => Some("fault.append.unknown"),
        AppendFault::Pending(s) => Some(match s {
            StoreFault::Database(_) => "fault.pending.database",
            StoreFault::Pool(_) => "fault.pending.pool",
            StoreFault::WrongRole => "fault.pending.wrong_role",
            StoreFault::SealRefused => "fault.pending.seal_refused",
            StoreFault::OpenFailed => "fault.pending.open_failed",
            StoreFault::Decode(_) => "fault.pending.decode",
            StoreFault::Corrupt(_) => "fault.pending.corrupt",
            StoreFault::Audit(_) => "fault.pending.audit",
            StoreFault::Witness(_) => "fault.pending.witness",
            StoreFault::OutOfOrder => "fault.pending.out_of_order",
            StoreFault::OtherHeadPending => "fault.pending.other_head",
            StoreFault::Refused(_) => "fault.pending.refused",
            StoreFault::KeyGenerationReused => "fault.pending.key_reused",
            StoreFault::ReceiptUnsigned => "fault.pending.receipt_unsigned",
        }),
        AppendFault::Fault(s) => Some(match s {
            StoreFault::Database(_) => "fault.append.database",
            StoreFault::Pool(_) => "fault.append.pool",
            StoreFault::WrongRole => "fault.append.wrong_role",
            StoreFault::SealRefused => "fault.append.seal_refused",
            StoreFault::OpenFailed => "fault.append.open_failed",
            StoreFault::Decode(_) => "fault.append.decode",
            StoreFault::Corrupt(_) => "fault.append.corrupt",
            StoreFault::Audit(_) => "fault.append.audit",
            StoreFault::Witness(_) => "fault.append.witness",
            StoreFault::OutOfOrder => "fault.append.out_of_order",
            StoreFault::OtherHeadPending => "fault.append.other_head",
            StoreFault::Refused(_) => "fault.append.refused",
            StoreFault::KeyGenerationReused => "fault.append.key_reused",
            StoreFault::ReceiptUnsigned => "fault.append.receipt_unsigned",
        }),
    }
}

/// The engine's error of a refused append.
fn append_error(f: AppendFault) -> CellAppendError {
    if let Some(class) = append_fault_class(&f) {
        // A failed write loses the line only.
        let _ = fstp_obs::log_to_stderr(&fstp_obs::LogEvent::StoreFault { class });
    }
    match f {
        AppendFault::Refused(e) => CellAppendError::Ledger(e),
        AppendFault::StepUpStale => CellAppendError::StepUpStale,
        // The step-up row conflicted: the one replay the fold does not rule
        // out before the append (I-78). A session-end row that conflicts
        // is a store that disagrees with the fold, which never names an
        // ended session again, so it reads as the store failing.
        AppendFault::StepUpReplayed => CellAppendError::StepUpReplayed,
        // ADR-026, I-85: the pending action was confirmed by an earlier
        // append. A refusal, never an outage.
        AppendFault::PendingConfirmed => CellAppendError::PendingConfirmed,
        AppendFault::SessionEndReplayed
        | AppendFault::OutboxDuplicate
        | AppendFault::Pending(_)
        | AppendFault::Unknown
        | AppendFault::Fault(_) => {
            CellAppendError::Ledger(AppendError::Store(StoreError::Unavailable))
        }
    }
}

impl<R, W> AsyncRecordStore<CellRecord> for PgCellStore<R, W>
where
    R: Runtime,
    W: PrepareWitness + Send + Sync + 'static,
{
    fn head(&self) -> impl std::future::Future<Output = Result<Seq, StoreError>> + Send {
        AsyncRecordStore::head(&self.inner)
    }

    async fn append(
        &mut self,
        expected: Seq,
        at: i64,
        command: [u8; 16],
        batch: Vec<CellRecord>,
    ) -> Result<Seq, AppendError> {
        let req = AppendRequest {
            expected,
            at,
            command,
            batch,
            side: fstp_cell_core::driver::SideEffects::default(),
        };
        self.append_cell(req)
            .await
            .map(|c| c.head)
            .map_err(CellAppendError::into_ledger)
    }

    fn read(
        &self,
        from: Seq,
        limit: usize,
        out: &mut Vec<Entry<CellRecord>>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        AsyncRecordStore::read(&self.inner, from, limit, out)
    }
}

impl<R, W> CellStore for PgCellStore<R, W>
where
    R: Runtime,
    W: PrepareWitness + Send + Sync + 'static,
{
    fn cell(&self) -> [u8; 16] {
        self.inner.cell()
    }

    async fn append_cell(&mut self, req: AppendRequest) -> Result<Committed, CellAppendError> {
        let side = side_effects(&req)?;
        let c = self
            .inner
            .append_committed(req.expected, req.at, req.command, req.batch, &side)
            .await
            .map_err(append_error)?;
        Ok(Committed {
            head: c.head,
            link: c.link.0,
            receipt: Some(ReceiptRef {
                witness_seq: c.witness_seq,
            }),
        })
    }

    async fn append_events(
        &mut self,
        at: i64,
        events: Vec<Vec<u8>>,
    ) -> Result<(), CellAppendError> {
        self.inner
            .append_events(at, events)
            .await
            .map(|_| ())
            .map_err(append_error)
    }

    async fn append_events_with(
        &mut self,
        at: i64,
        events: Vec<Vec<u8>>,
        own: Vec<fstp_pgstore::OwnRow>,
    ) -> Result<(), CellAppendError> {
        self.inner
            .append_events_with(at, events, &own)
            .await
            .map(|_| ())
            .map_err(append_error)
    }

    async fn stored_commit(&self, seq: Seq) -> Result<Option<StoredCommit>, StoreError> {
        let c = self
            .inner
            .stored_commit(seq)
            .await
            .map_err(StoreError::from)?;
        Ok(c.map(|c| StoredCommit {
            link: c.link.0,
            receipt: c.witness_seq.map(|witness_seq| ReceiptRef { witness_seq }),
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use fstp_auth::AuthRecord;
    use fstp_cell_core::text::TextRecord;

    fn request(batch: Vec<CellRecord>, side: fstp_cell_core::driver::SideEffects) -> AppendRequest {
        AppendRequest {
            expected: Seq::ZERO,
            at: 1,
            command: [0x42; 16],
            batch,
            side,
        }
    }

    fn fired(event: u8, outboxes: &[u8]) -> CellRecord {
        use fstp_cell_core::timeline::{FiredMessage, TimelineRecord};
        CellRecord::Timeline(TimelineRecord::EventFired {
            event: [event; 32],
            messages: outboxes
                .iter()
                .map(|o| FiredMessage {
                    outbox: [*o; 16],
                    idem: [o.wrapping_add(100); 32],
                    template: 1,
                    version: 1,
                })
                .collect(),
        })
    }

    fn bodies(outboxes: &[u8]) -> fstp_cell_core::driver::SideEffects {
        fstp_cell_core::driver::SideEffects {
            outbox: outboxes
                .iter()
                .map(|o| fstp_cell_core::timeline::MessageBody {
                    outbox: [*o; 16],
                    body: vec![*o; 3],
                })
                .collect(),
            ..Default::default()
        }
    }

    /// I-25, I-26, M6 design section 3.1: the outbox rows of an append are
    /// exactly the messages its `EventFired` records list, in order, each
    /// with its listed id and idempotency key and its rendered body.
    #[test]
    fn i26_outbox_rows_are_the_fired_messages() {
        let batch = vec![
            fired(1, &[1, 2]),
            CellRecord::Text(TextRecord::TextPut { id: [9; 16] }),
            fired(2, &[3]),
        ];
        let got = side_effects(&request(batch, bodies(&[1, 2, 3]))).unwrap();
        type Row = ([u8; 16], u16, [u8; 32], Vec<u8>);
        let rows: Vec<Row> = got
            .outbox
            .iter()
            .map(|r| (r.id, r.kind, r.idem, r.body.clone()))
            .collect();
        let kind = fstp_cell_core::timeline::OUTBOX_KIND_EMAIL;
        assert_eq!(
            rows,
            vec![
                ([1; 16], kind, [101; 32], vec![1; 3]),
                ([2; 16], kind, [102; 32], vec![2; 3]),
                ([3; 16], kind, [103; 32], vec![3; 3]),
            ]
        );
    }

    /// I-25, M6 design section 3.1: a body with no fired message, a fired
    /// message with no body, or a body under another id is refused before
    /// any row is written. So no outbox row exists without the
    /// `EventFired` that traces it, and no fired message lacks its row.
    #[test]
    fn i25_outbox_bodies_without_their_fired_messages_are_refused() {
        let refused = Err(CellAppendError::Ledger(AppendError::Store(
            StoreError::Unavailable,
        )));
        for (batch, side) in [
            (Vec::new(), bodies(&[1])),
            (vec![fired(1, &[1, 2])], bodies(&[1])),
            (vec![fired(1, &[1])], bodies(&[])),
            (vec![fired(1, &[1, 2])], bodies(&[2, 1])),
            (vec![fired(1, &[1])], bodies(&[4])),
        ] {
            assert_eq!(side_effects(&request(batch, side)), refused);
        }
        assert!(side_effects(&request(vec![fired(1, &[])], bodies(&[]))).is_ok());
    }

    /// Issue 6 L10, ADR-008, R-LG-04 (PR 11 loose end): a session that the
    /// flagging of its passkey ends gets the cause that names the disabled
    /// passkey. Every other ended session keeps the cause "ended by a
    /// record".
    #[test]
    fn issue6_l10_r_lg_04_session_end_cause_names_the_disabled_passkey() {
        use fstp_pgstore::{SESSION_END_BY_RECORD, SESSION_END_CREDENTIAL_DISABLED};
        let flagged = vec![
            CellRecord::Auth(AuthRecord::CredentialSuspect {
                account: fstp_domain::id::AccountId::from_raw(5),
                credential: vec![9; 16],
            }),
            CellRecord::Auth(AuthRecord::SessionEnded { session: [2; 16] }),
        ];
        let side = |s: [u8; 16]| fstp_cell_core::driver::SideEffects {
            sessions_ended: vec![s],
            ..Default::default()
        };
        let got = side_effects(&request(flagged, side([2; 16]))).unwrap();
        assert_eq!(
            got.sessions_ended,
            vec![SessionEnd {
                session: [2; 16],
                record: 1,
                cause: SESSION_END_CREDENTIAL_DISABLED,
            }]
        );
        let plain = vec![CellRecord::Auth(AuthRecord::SessionEnded {
            session: [3; 16],
        })];
        let got = side_effects(&request(plain, side([3; 16]))).unwrap();
        assert_eq!(got.sessions_ended[0].cause, SESSION_END_BY_RECORD);
        assert_ne!(SESSION_END_BY_RECORD, SESSION_END_CREDENTIAL_DISABLED);
    }

    /// I-77, I-78, design section 5.3 step 6: each `auth_log` row names
    /// the record of the batch it belongs to. The step-up row is keyed by
    /// the step-up id, the challenge id end to end, and names its
    /// `StepUpConsumed` record. Each session row names its `SessionEnded`
    /// record.
    #[test]
    fn i78_side_effects_name_the_records_they_belong_to() {
        let id = [0xC4; 16];
        let batch = vec![
            CellRecord::Text(TextRecord::TextPut { id: [1; 16] }),
            CellRecord::Auth(AuthRecord::SessionEnded { session: [2; 16] }),
            CellRecord::Auth(AuthRecord::SessionEnded { session: [3; 16] }),
            CellRecord::Auth(AuthRecord::StepUpConsumed { id }),
        ];
        let side = fstp_cell_core::driver::SideEffects {
            stepup_consumed: Some(id),
            stepup_fresh_until: Some(7),
            sessions_ended: vec![[2; 16], [3; 16]],
            outbox: Vec::new(),
            ..Default::default()
        };
        let got = side_effects(&request(batch, side)).unwrap();
        assert_eq!(
            got.stepup_consumed,
            Some(StepUpUse {
                challenge: id,
                record: 3,
            })
        );
        assert_eq!(got.stepup_fresh_until, Some(7));
        assert_eq!(
            got.sessions_ended,
            vec![
                SessionEnd {
                    session: [2; 16],
                    record: 1,
                    cause: fstp_pgstore::SESSION_END_BY_RECORD,
                },
                SessionEnd {
                    session: [3; 16],
                    record: 2,
                    cause: fstp_pgstore::SESSION_END_BY_RECORD,
                },
            ]
        );
        assert!(got.outbox.is_empty());
    }

    /// I-77, I-78, design section 5.3: a side effect with no record of its
    /// batch, or a record with no side effect, is refused before any row
    /// is written, so no `auth_log` row ever lacks its ledger entry.
    #[test]
    fn i78_side_effects_without_their_records_are_refused() {
        let refused = Err(CellAppendError::Ledger(AppendError::Store(
            StoreError::Unavailable,
        )));
        let consumed = |id| CellRecord::Auth(AuthRecord::StepUpConsumed { id });
        let side = |stepup: Option<[u8; 16]>, sessions: Vec<[u8; 16]>| {
            fstp_cell_core::driver::SideEffects {
                stepup_consumed: stepup,
                stepup_fresh_until: None,
                sessions_ended: sessions,
                outbox: Vec::new(),
                ..Default::default()
            }
        };
        assert_eq!(
            side_effects(&request(
                vec![consumed([1; 16])],
                side(Some([2; 16]), Vec::new())
            )),
            refused
        );
        assert_eq!(
            side_effects(&request(vec![consumed([1; 16])], side(None, vec![[5; 16]]))),
            refused
        );
        let ended = CellRecord::Auth(AuthRecord::SessionEnded { session: [5; 16] });
        assert_eq!(
            side_effects(&request(vec![ended], side(None, Vec::new()))),
            refused
        );
    }

    /// I-78, design sections 4.2 and 5.3: a `StepUpConsumed` record that
    /// the driver's side effects do not name is refused before any row is
    /// written, as is a second one. So the plain `AsyncRecordStore::append`
    /// path, which names no side effects, never commits a consumption
    /// without the `auth_log.stepup_consumed` primary key behind it.
    #[test]
    fn i78_a_step_up_consumption_never_commits_without_its_row() {
        let refused = Err(CellAppendError::Ledger(AppendError::Store(
            StoreError::Unavailable,
        )));
        let consumed = |id| CellRecord::Auth(AuthRecord::StepUpConsumed { id });
        let side = |stepup: Option<[u8; 16]>| fstp_cell_core::driver::SideEffects {
            stepup_consumed: stepup,
            stepup_fresh_until: None,
            sessions_ended: Vec::new(),
            outbox: Vec::new(),
            ..Default::default()
        };
        assert_eq!(
            side_effects(&request(vec![consumed([1; 16])], side(None))),
            refused
        );
        assert_eq!(
            side_effects(&request(
                vec![consumed([1; 16]), consumed([1; 16])],
                side(Some([1; 16]))
            )),
            refused
        );
        assert_eq!(
            side_effects(&request(
                vec![consumed([1; 16]), consumed([2; 16])],
                side(Some([1; 16]))
            )),
            refused
        );
        let text = CellRecord::Text(TextRecord::TextPut { id: [3; 16] });
        assert!(side_effects(&request(vec![text], side(None))).is_ok());
    }

    /// I-78, design section 8.4: a stale or replayed step-up refuses the
    /// commit as a step-up refusal, never as an outage. A session-end row
    /// that conflicts is never read as a step-up replay, even in a batch
    /// that consumes a step-up. Contract refusals pass through, and every
    /// other fault is the store failing.
    /// R-NF-02: each store fault logs its own exact class, at most 32
    /// bytes, and the log encoder accepts every one.
    #[test]
    fn rnf02_every_store_fault_logs_its_exact_class() {
        let faults = || {
            [
                (
                    StoreFault::Database(fstp_pgstore::DbFault {
                        kind: fstp_pgwire::ErrorKind::Io,
                        sqlstate: None,
                    }),
                    "database",
                ),
                (
                    StoreFault::Pool(fstp_pgstore::PoolError::ForeignRole),
                    "pool",
                ),
                (StoreFault::WrongRole, "wrong_role"),
                (StoreFault::SealRefused, "seal_refused"),
                (StoreFault::OpenFailed, "open_failed"),
                (StoreFault::Decode(DecodeError::Truncated), "decode"),
                (StoreFault::Corrupt("gap"), "corrupt"),
                (
                    StoreFault::Audit(fstp_audit::AuditError::Decode(
                        fstp_audit::DecodeError::Truncated,
                    )),
                    "audit",
                ),
                (
                    StoreFault::Witness(fstp_audit::anchorer::WitnessFault::Unreachable),
                    "witness",
                ),
                (StoreFault::OutOfOrder, "out_of_order"),
                (StoreFault::OtherHeadPending, "other_head"),
                (StoreFault::Refused("input"), "refused"),
                (StoreFault::KeyGenerationReused, "key_reused"),
                (StoreFault::ReceiptUnsigned, "receipt_unsigned"),
            ]
        };
        let mut cases: Vec<(AppendFault, String)> = vec![
            (AppendFault::Unknown, "fault.append.unknown".into()),
            (
                AppendFault::SessionEndReplayed,
                "fault.append.session_end".into(),
            ),
            (
                AppendFault::OutboxDuplicate,
                "fault.append.outbox_duplicate".into(),
            ),
        ];
        for (s, kind) in faults() {
            cases.push((AppendFault::Pending(s), format!("fault.pending.{kind}")));
        }
        for (s, kind) in faults() {
            cases.push((AppendFault::Fault(s), format!("fault.append.{kind}")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (f, want) in &cases {
            let class = append_fault_class(f).unwrap_or_else(|| panic!("{f:?}"));
            assert_eq!(class, want, "{f:?}");
            assert!(seen.insert(class), "{class} is logged for two faults");
            assert_eq!(
                fstp_obs::encode_log(&fstp_obs::LogEvent::StoreFault { class }).as_deref(),
                Ok(format!("{{\"event\":\"store_fault\",\"class\":\"{class}\"}}\n").as_str()),
                "{class}"
            );
        }
        for f in [
            AppendFault::StepUpStale,
            AppendFault::StepUpReplayed,
            AppendFault::PendingConfirmed,
        ] {
            assert_eq!(append_fault_class(&f), None, "{f:?}");
        }
    }

    #[test]
    fn i78_store_refusals_map_to_the_engine_refusals() {
        assert_eq!(
            append_error(AppendFault::StepUpStale),
            CellAppendError::StepUpStale
        );
        assert_eq!(
            append_error(AppendFault::StepUpReplayed),
            CellAppendError::StepUpReplayed
        );
        let unavailable = CellAppendError::Ledger(AppendError::Store(StoreError::Unavailable));
        assert_eq!(append_error(AppendFault::SessionEndReplayed), unavailable);
        assert_eq!(append_fault_class(&AppendFault::StepUpStale), None);
        assert_eq!(append_fault_class(&AppendFault::PendingConfirmed), None);
        assert_eq!(append_error(AppendFault::Unknown), unavailable);
        let dup = AppendError::DuplicateCommand {
            at: Seq::from_raw(4),
        };
        assert_eq!(
            append_error(AppendFault::Refused(dup)),
            CellAppendError::Ledger(dup)
        );
    }

    /// ADR-007, design section 5.3: the store decodes a cell record at a
    /// published schema, and refuses an unpublished schema with a typed
    /// error that quotes nothing.
    #[test]
    fn adr007_cell_decoder_refuses_an_unpublished_schema() {
        let r = CellRecord::Text(TextRecord::TextPut { id: [1; 16] });
        let bytes = fstp_cell_core::encode_cell_record(&r);
        assert_eq!(decode_cell_record(&bytes, fstp_ledger::SCHEMA_V1), Ok(r));
        assert!(matches!(
            decode_cell_record(&bytes, 999),
            Err(DecodeError::Record(_))
        ));
    }
}
