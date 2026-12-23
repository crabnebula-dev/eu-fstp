//! The record of destructive control-plane jobs in the `cp` database
//! (ADR-011 "Two-operator approval", ADR-012 "Decisions of 2026-12-21"
//! item 8, decided by Daniel on 2026-12-21, option c).
//!
//! The approval book ([`crate::approval::ApprovalBook`]) stays pure. It
//! reports each change it makes as a [`BookChange`]. [`apply`] writes a
//! batch of changes in one transaction:
//!
//! - an admitted job of any kind (`erase-cell`, an agent drop,
//!   `declare-restore`) becomes a `cp.job` row;
//! - every logged event becomes a `cp.job_event` row, which no role may
//!   change or delete;
//! - an open approval becomes a `cp.job_approval` row with its evidence,
//!   and its digests become `cp.job_approval_digest` rows. A digest the
//!   approval admitted is marked closed, and an approval with no open
//!   digest left is deleted.
//!
//! After a restart, [`load_open`] reads the approvals that are still
//! fresh, and [`crate::operator::OperatorLogin::with_open_approvals`]
//! puts them back into the book. The caller writes the changes before it
//! answers an approval or runs an admitted job, so a job never runs on an
//! approval the store has not recorded as spent.
//!
//! The three columns of the passkey assertion take the interim column
//! class `PasskeyAssertion`, pending Daniel (ADR-011 record of
//! 2026-12-21).

use fstp_cp_proto::{CellId, StaffRef};
use fstp_pgwire::{Client, Row, Uuid};
use fstp_rt::Runtime;
use fstp_webauthn::AssertionResponse;

use crate::ControlError;
use crate::approval::{
    APPROVAL_LIFETIME_SECS, ApprovalBatch, ApprovalEvent, ApprovalEvidence, BookChange, JobDigest,
    JobKind, JobRecord, MAX_BATCH, OpenApproval,
};
use crate::erase::ErasureStep;
use crate::pg::CellDatabase;
use crate::placement::ClusterId;

/// The state of an admitted job in `cp.job`.
const STATE_ADMITTED: i16 = 1;

fn db_error(_: fstp_pgwire::Error) -> ControlError {
    ControlError::Database("cp job record")
}

fn bad_row() -> ControlError {
    ControlError::Database("cp job record row")
}

/// One `cp.job_event` row, without its sequence number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct EventRow {
    event: i16,
    digest: [u8; 32],
    staff: Option<[u8; 16]>,
    second_by: Option<[u8; 16]>,
    request: Option<[u8; 16]>,
    step: Option<i16>,
    cluster: Option<[u8; 16]>,
    db: Option<i16>,
    count: Option<i32>,
    at: i64,
}

const fn db_code(db: CellDatabase) -> i16 {
    match db {
        CellDatabase::App => 1,
        CellDatabase::Vault => 2,
    }
}

const fn db_of(code: i16) -> Option<CellDatabase> {
    match code {
        1 => Some(CellDatabase::App),
        2 => Some(CellDatabase::Vault),
        _ => None,
    }
}

/// The row of `e`.
fn event_row(e: &ApprovalEvent) -> EventRow {
    match *e {
        ApprovalEvent::Approved { digest, staff, at } => EventRow {
            event: 1,
            digest: digest.0,
            staff: Some(staff.0),
            at,
            ..EventRow::default()
        },
        ApprovalEvent::ApprovedBatch {
            batch,
            jobs,
            staff,
            at,
        } => EventRow {
            event: 2,
            digest: batch,
            staff: Some(staff.0),
            count: Some(i32::from(jobs)),
            at,
            ..EventRow::default()
        },
        ApprovalEvent::Refused {
            digest,
            requester,
            at,
        } => EventRow {
            event: 3,
            digest: digest.0,
            staff: Some(requester.0),
            at,
            ..EventRow::default()
        },
        ApprovalEvent::Ran {
            digest,
            approvers,
            at,
        } => EventRow {
            event: 4,
            digest: digest.0,
            staff: Some(approvers[0].0),
            second_by: Some(approvers[1].0),
            at,
            ..EventRow::default()
        },
        ApprovalEvent::CustodyCall {
            digest,
            request,
            at,
        } => EventRow {
            event: 5,
            digest: digest.0,
            request: Some(request),
            at,
            ..EventRow::default()
        },
        ApprovalEvent::Step { digest, step, at } => {
            let mut row = EventRow {
                event: 6,
                digest: digest.0,
                at,
                ..EventRow::default()
            };
            match step {
                ErasureStep::KeysDestroyed { count } => {
                    row.step = Some(1);
                    row.count = Some(i32::from(count));
                }
                ErasureStep::DatabaseDropped { cluster, database } => {
                    row.step = Some(2);
                    row.cluster = Some(cluster.0);
                    row.db = Some(db_code(database));
                }
                ErasureStep::RolesDropped { cluster, database } => {
                    row.step = Some(3);
                    row.cluster = Some(cluster.0);
                    row.db = Some(db_code(database));
                }
                ErasureStep::HbaRewritten { cluster } => {
                    row.step = Some(4);
                    row.cluster = Some(cluster.0);
                }
                ErasureStep::WitnessCellRevoked => row.step = Some(5),
                ErasureStep::RoutesRemoved { count } => {
                    row.step = Some(6);
                    row.count = Some(i32::from(count));
                }
            }
            row
        }
    }
}

/// The event of `r`, or `None` for a row no event writes.
fn event_of(r: &EventRow) -> Option<ApprovalEvent> {
    let digest = JobDigest(r.digest);
    let at = r.at;
    let u16_count = || r.count.and_then(|c| u16::try_from(c).ok());
    let cluster = || r.cluster.map(ClusterId);
    let only = |staff: bool, second: bool, request: bool| {
        r.staff.is_some() == staff
            && r.second_by.is_some() == second
            && r.request.is_some() == request
    };
    match r.event {
        1 if only(true, false, false) && r.step.is_none() && r.count.is_none() => {
            Some(ApprovalEvent::Approved {
                digest,
                staff: StaffRef(r.staff?),
                at,
            })
        }
        2 if only(true, false, false) && r.step.is_none() => Some(ApprovalEvent::ApprovedBatch {
            batch: r.digest,
            jobs: u8::try_from(r.count?).ok()?,
            staff: StaffRef(r.staff?),
            at,
        }),
        3 if only(true, false, false) && r.step.is_none() && r.count.is_none() => {
            Some(ApprovalEvent::Refused {
                digest,
                requester: StaffRef(r.staff?),
                at,
            })
        }
        4 if only(true, true, false) && r.step.is_none() && r.count.is_none() => {
            Some(ApprovalEvent::Ran {
                digest,
                approvers: [StaffRef(r.staff?), StaffRef(r.second_by?)],
                at,
            })
        }
        5 if only(false, false, true) && r.step.is_none() && r.count.is_none() => {
            Some(ApprovalEvent::CustodyCall {
                digest,
                request: r.request?,
                at,
            })
        }
        6 if only(false, false, false) => {
            let step = match (r.step?, r.cluster, r.db, r.count) {
                (1, None, None, Some(_)) => ErasureStep::KeysDestroyed {
                    count: u16_count()?,
                },
                (2, Some(_), Some(d), None) => ErasureStep::DatabaseDropped {
                    cluster: cluster()?,
                    database: db_of(d)?,
                },
                (3, Some(_), Some(d), None) => ErasureStep::RolesDropped {
                    cluster: cluster()?,
                    database: db_of(d)?,
                },
                (4, Some(_), None, None) => ErasureStep::HbaRewritten {
                    cluster: cluster()?,
                },
                (5, None, None, None) => ErasureStep::WitnessCellRevoked,
                (6, None, None, Some(_)) => ErasureStep::RoutesRemoved {
                    count: u16_count()?,
                },
                _ => return None,
            };
            Some(ApprovalEvent::Step { digest, step, at })
        }
        _ => None,
    }
}

/// The digests of `a` in their stored order, each with whether it is
/// still open: the batch of its evidence, or its one digest.
fn approval_digests(a: &OpenApproval) -> Vec<(JobDigest, bool)> {
    match a.evidence.as_ref().and_then(|e| e.batch.as_ref()) {
        Some(b) => b
            .digests()
            .iter()
            .map(|d| (*d, a.open.contains(d)))
            .collect(),
        None => a.open.iter().map(|d| (*d, true)).collect(),
    }
}

/// Writes `changes` in one transaction, in their order. Nothing is
/// written when any change fails.
///
/// # Errors
///
/// [`ControlError::Database`] for a refused statement or a lost
/// connection, and for a change a column check refuses.
pub async fn apply<R: Runtime>(
    client: &mut Client<R>,
    changes: &[BookChange],
) -> Result<(), ControlError> {
    if changes.is_empty() {
        return Ok(());
    }
    let mut tx = client.transaction().await.map_err(db_error)?;
    for c in changes {
        match c {
            BookChange::Approved(a) => {
                let ev = a.evidence.as_ref();
                let id = Uuid::from_bytes(a.id);
                let staff = a.staff.0.to_vec();
                let batch = ev.is_some_and(|e| e.batch.is_some());
                let issued_at = ev.map(|e| e.issued_at);
                let nonce = ev.map(|e| e.nonce.to_vec());
                let cred = ev.map(|e| e.assertion.credential_id.clone());
                let auth = ev.map(|e| e.assertion.authenticator_data.clone());
                let client_data = ev.map(|e| e.assertion.client_data_json.clone());
                let sig = ev.map(|e| e.assertion.signature.clone());
                tx.execute(
                    "INSERT INTO cp.job_approval (id, staff, at, batch, issued_at, nonce, \
                     cred_id, authenticator_data, client_data, signature) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                    &[
                        &id,
                        &staff,
                        &a.at,
                        &batch,
                        &issued_at,
                        &nonce,
                        &cred,
                        &auth,
                        &client_data,
                        &sig,
                    ],
                )
                .await
                .map_err(db_error)?;
                for (i, (d, open)) in approval_digests(a).iter().enumerate() {
                    let position = i16::try_from(i).map_err(|_| bad_row())?;
                    let digest = d.0.to_vec();
                    tx.execute(
                        "INSERT INTO cp.job_approval_digest (approval_id, position, digest, open) \
                         VALUES ($1, $2, $3, $4)",
                        &[&id, &position, &digest, open],
                    )
                    .await
                    .map_err(db_error)?;
                }
            }
            BookChange::Spent { approval, digest } => {
                let id = Uuid::from_bytes(*approval);
                let digest = digest.0.to_vec();
                tx.execute(
                    "UPDATE cp.job_approval_digest SET open = false \
                     WHERE approval_id = $1 AND digest = $2",
                    &[&id, &digest],
                )
                .await
                .map_err(db_error)?;
                tx.execute(
                    "DELETE FROM cp.job_approval a WHERE a.id = $1 AND NOT EXISTS \
                     (SELECT 1 FROM cp.job_approval_digest d WHERE d.approval_id = a.id AND d.open)",
                    &[&id],
                )
                .await
                .map_err(db_error)?;
            }
            BookChange::Dropped(approval) => {
                let id = Uuid::from_bytes(*approval);
                tx.execute("DELETE FROM cp.job_approval WHERE id = $1", &[&id])
                    .await
                    .map_err(db_error)?;
            }
            BookChange::Admitted(j) => {
                let id = Uuid::from_bytes(j.id);
                let kind = i16::from(j.kind.code());
                let cluster = j.cluster.map(|c| c.0.to_vec());
                let cell = j.cell.map(|c| c.0.to_vec());
                let first = j.approvers[0].0.to_vec();
                let second = j.approvers[1].0.to_vec();
                let digest = j.digest.0.to_vec();
                tx.execute(
                    "INSERT INTO cp.job (id, cluster_id, kind, state, approved_by, at, digest, \
                     cell_id, second_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    &[
                        &id,
                        &cluster,
                        &kind,
                        &STATE_ADMITTED,
                        &first,
                        &j.at,
                        &digest,
                        &cell,
                        &second,
                    ],
                )
                .await
                .map_err(db_error)?;
            }
            BookChange::Logged(e) => {
                let r = event_row(e);
                let digest = r.digest.to_vec();
                let staff = r.staff.map(|s| s.to_vec());
                let second = r.second_by.map(|s| s.to_vec());
                let request = r.request.map(|s| s.to_vec());
                let cluster = r.cluster.map(|s| s.to_vec());
                tx.execute(
                    "INSERT INTO cp.job_event (event, digest, staff, second_by, request, step, \
                     cluster_id, db, count, at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                    &[
                        &r.event, &digest, &staff, &second, &request, &r.step, &cluster, &r.db,
                        &r.count, &r.at,
                    ],
                )
                .await
                .map_err(db_error)?;
            }
        }
    }
    tx.commit().await.map_err(db_error)
}

fn bytes<const N: usize>(row: &Row, column: &str) -> Result<[u8; N], ControlError> {
    let v: Vec<u8> = row.get(column).map_err(|_| bad_row())?;
    <[u8; N]>::try_from(v.as_slice()).map_err(|_| bad_row())
}

fn opt_bytes<const N: usize>(row: &Row, column: &str) -> Result<Option<[u8; N]>, ControlError> {
    let v: Option<Vec<u8>> = row.get(column).map_err(|_| bad_row())?;
    v.map(|v| <[u8; N]>::try_from(v.as_slice()).map_err(|_| bad_row()))
        .transpose()
}

/// Deletes the approvals that are no longer fresh at `now`, then reads
/// the rest, oldest first, for
/// [`crate::operator::OperatorLogin::with_open_approvals`].
///
/// # Errors
///
/// [`ControlError::Database`] for a refused statement, a lost connection,
/// or a row outside the grammar of the tables.
pub async fn load_open<R: Runtime>(
    client: &mut Client<R>,
    now: i64,
) -> Result<Vec<OpenApproval>, ControlError> {
    let oldest = now.saturating_sub(APPROVAL_LIFETIME_SECS);
    client
        .execute("DELETE FROM cp.job_approval WHERE at < $1", &[&oldest])
        .await
        .map_err(db_error)?;
    let rows = client
        .query(
            "SELECT id, staff, at, batch, issued_at, nonce, cred_id, authenticator_data, \
             client_data, signature FROM cp.job_approval ORDER BY at, id",
            &[],
        )
        .await
        .map_err(db_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: Uuid = row.get("id").map_err(|_| bad_row())?;
        let digests = client
            .query(
                "SELECT digest, open FROM cp.job_approval_digest WHERE approval_id = $1 \
                 ORDER BY position",
                &[&id],
            )
            .await
            .map_err(db_error)?;
        if digests.is_empty() || digests.len() > MAX_BATCH {
            return Err(bad_row());
        }
        let mut all = Vec::with_capacity(digests.len());
        let mut open = Vec::new();
        for d in &digests {
            let digest = JobDigest(bytes::<32>(d, "digest")?);
            if d.get::<bool>("open").map_err(|_| bad_row())? {
                open.push(digest);
            }
            all.push(digest);
        }
        let batch: bool = row.get("batch").map_err(|_| bad_row())?;
        let issued_at: Option<i64> = row.get("issued_at").map_err(|_| bad_row())?;
        let evidence = match issued_at {
            None => None,
            Some(issued_at) => {
                let field = |c: &str| -> Result<Vec<u8>, ControlError> {
                    row.get::<Option<Vec<u8>>>(c)
                        .map_err(|_| bad_row())?
                        .ok_or_else(bad_row)
                };
                Some(ApprovalEvidence {
                    issued_at,
                    nonce: opt_bytes::<32>(row, "nonce")?.ok_or_else(bad_row)?,
                    batch: if batch {
                        Some(ApprovalBatch::new(all).map_err(|_| bad_row())?)
                    } else {
                        None
                    },
                    assertion: AssertionResponse {
                        credential_id: field("cred_id")?,
                        client_data_json: field("client_data")?,
                        authenticator_data: field("authenticator_data")?,
                        signature: field("signature")?,
                    },
                })
            }
        };
        out.push(OpenApproval {
            id: *id.as_bytes(),
            open,
            staff: StaffRef(bytes::<16>(row, "staff")?),
            at: row.get("at").map_err(|_| bad_row())?,
            evidence,
        });
    }
    Ok(out)
}

/// The logged events, oldest first, the newest `limit` of them.
///
/// # Errors
///
/// [`ControlError::Database`] for a refused statement, a lost connection,
/// or a row no event writes.
pub async fn read_log<R: Runtime>(
    client: &mut Client<R>,
    limit: i64,
) -> Result<Vec<ApprovalEvent>, ControlError> {
    let rows = client
        .query(
            "SELECT * FROM (SELECT seq, event, digest, staff, second_by, request, step, \
             cluster_id, db, count, at FROM cp.job_event ORDER BY seq DESC LIMIT $1) e \
             ORDER BY seq",
            &[&limit],
        )
        .await
        .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            let r = EventRow {
                event: row.get("event").map_err(|_| bad_row())?,
                digest: bytes::<32>(row, "digest")?,
                staff: opt_bytes::<16>(row, "staff")?,
                second_by: opt_bytes::<16>(row, "second_by")?,
                request: opt_bytes::<16>(row, "request")?,
                step: row.get("step").map_err(|_| bad_row())?,
                cluster: opt_bytes::<16>(row, "cluster_id")?,
                db: row.get("db").map_err(|_| bad_row())?,
                count: row.get("count").map_err(|_| bad_row())?,
                at: row.get("at").map_err(|_| bad_row())?,
            };
            event_of(&r).ok_or_else(bad_row)
        })
        .collect()
}

/// The admitted jobs, oldest first.
///
/// # Errors
///
/// [`ControlError::Database`] for a refused statement, a lost connection,
/// or a row outside the grammar of the table.
pub async fn read_jobs<R: Runtime>(client: &mut Client<R>) -> Result<Vec<JobRecord>, ControlError> {
    let rows = client
        .query(
            "SELECT id, cluster_id, kind, approved_by, at, digest, cell_id, second_by \
             FROM cp.job ORDER BY at, id",
            &[],
        )
        .await
        .map_err(db_error)?;
    rows.iter()
        .map(|row| {
            let id: Uuid = row.get("id").map_err(|_| bad_row())?;
            let kind: i16 = row.get("kind").map_err(|_| bad_row())?;
            Ok(JobRecord {
                id: *id.as_bytes(),
                digest: JobDigest(bytes::<32>(row, "digest")?),
                kind: u8::try_from(kind)
                    .ok()
                    .and_then(JobKind::from_code)
                    .ok_or_else(bad_row)?,
                cluster: opt_bytes::<16>(row, "cluster_id")?.map(ClusterId),
                cell: opt_bytes::<16>(row, "cell_id")?.map(CellId),
                approvers: [
                    StaffRef(bytes::<16>(row, "approved_by")?),
                    StaffRef(bytes::<16>(row, "second_by")?),
                ],
                at: row.get("at").map_err(|_| bad_row())?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: u8) -> JobDigest {
        JobDigest([n; 32])
    }

    fn every_event() -> Vec<ApprovalEvent> {
        let at = 1_800_000_000;
        let s = StaffRef([1; 16]);
        let t = StaffRef([2; 16]);
        let c = ClusterId([3; 16]);
        let steps = [
            ErasureStep::KeysDestroyed { count: 7 },
            ErasureStep::DatabaseDropped {
                cluster: c,
                database: CellDatabase::App,
            },
            ErasureStep::RolesDropped {
                cluster: c,
                database: CellDatabase::Vault,
            },
            ErasureStep::HbaRewritten { cluster: c },
            ErasureStep::WitnessCellRevoked,
            ErasureStep::RoutesRemoved { count: 65_535 },
        ];
        let mut out = vec![
            ApprovalEvent::Approved {
                digest: d(1),
                staff: s,
                at,
            },
            ApprovalEvent::ApprovedBatch {
                batch: [9; 32],
                jobs: 5,
                staff: t,
                at,
            },
            ApprovalEvent::Refused {
                digest: d(2),
                requester: s,
                at,
            },
            ApprovalEvent::Ran {
                digest: d(3),
                approvers: [s, t],
                at,
            },
            ApprovalEvent::CustodyCall {
                digest: d(4),
                request: [5; 16],
                at,
            },
        ];
        out.extend(steps.into_iter().map(|step| ApprovalEvent::Step {
            digest: d(6),
            step,
            at,
        }));
        out
    }

    /// ADR-011 "Log", ADR-012 "Decisions of 2026-12-21" item 8: every
    /// event of the approval log has one `cp.job_event` row, and reads
    /// back as itself.
    #[test]
    fn adr011_every_logged_event_round_trips_through_its_row() {
        for e in every_event() {
            assert_eq!(event_of(&event_row(&e)), Some(e.clone()), "{e:?}");
        }
    }

    /// ADR-012 "Decisions of 2026-12-21" item 8: a row that no event
    /// writes reads as nothing, so [`read_log`] refuses it.
    #[test]
    fn adr011_a_row_outside_the_grammar_reads_as_no_event() {
        let ran = event_row(&ApprovalEvent::Ran {
            digest: d(3),
            approvers: [StaffRef([1; 16]), StaffRef([2; 16])],
            at: 1,
        });
        let bad = [
            EventRow {
                event: 0,
                ..ran.clone()
            },
            EventRow {
                event: 7,
                ..ran.clone()
            },
            EventRow {
                second_by: None,
                ..ran.clone()
            },
            EventRow {
                request: Some([1; 16]),
                ..ran.clone()
            },
            EventRow {
                event: 6,
                step: Some(2),
                cluster: Some([1; 16]),
                db: Some(3),
                ..EventRow::default()
            },
            EventRow {
                event: 6,
                step: Some(1),
                count: Some(70_000),
                ..EventRow::default()
            },
            EventRow {
                event: 2,
                staff: Some([1; 16]),
                count: Some(300),
                ..EventRow::default()
            },
        ];
        for r in bad {
            assert_eq!(event_of(&r), None, "{r:?}");
        }
    }

    /// ADR-012 "Decisions of 2026-12-21" item 8: an approval of one job
    /// stores that job. A batch approval stores its whole batch in order
    /// and marks which jobs it still admits. An approval with no open job
    /// stores nothing.
    #[test]
    fn adr011_approval_digests_keep_the_batch_order() {
        let one = OpenApproval {
            id: [1; 16],
            open: vec![d(1)],
            staff: StaffRef([1; 16]),
            at: 1,
            evidence: None,
        };
        assert_eq!(approval_digests(&one), vec![(d(1), true)]);
        let batch = ApprovalBatch::new(vec![d(3), d(1), d(2)]).unwrap_or_else(|_| panic!());
        let evidence = ApprovalEvidence {
            issued_at: 1,
            nonce: [0; 32],
            batch: Some(batch),
            assertion: AssertionResponse {
                credential_id: vec![1],
                client_data_json: vec![1],
                authenticator_data: vec![1; 37],
                signature: vec![1],
            },
        };
        let some = OpenApproval {
            open: vec![d(2), d(3)],
            evidence: Some(evidence),
            ..one.clone()
        };
        assert_eq!(
            approval_digests(&some),
            vec![(d(3), true), (d(1), false), (d(2), true)]
        );
        let none = OpenApproval {
            open: Vec::new(),
            ..one
        };
        assert!(approval_digests(&none).is_empty());
    }
}
