//! The chain verifier (I-24, design section 7.1, ADR-010 "Verifier").
//!
//! It needs no content key. It checks, in this order, and reports the
//! first change it finds:
//!
//! 1. Row order: rows are numbered 1, 2, 3 in stored order.
//! 2. Ledger coverage: each kind 1 row names one stored entry, and each
//!    entry has exactly one row.
//! 3. Stored hashes and links, from genesis.
//! 4. The anchor rows of `audit.anchor`: each matches its receipt and the
//!    chain at its row, and the witness holds its prepare.
//! 5. The witness log: every prepared link is a present row, or carries
//!    an `Abort` or an `InDoubtAbsent`, never both. Every row is covered
//!    by a receipted prepare.
//! 6. The anchor and receipt signatures, in both stored copies: every row
//!    of `audit.anchor`, then every prepare of the witness log, aborted
//!    and in-doubt ones included. An anchor verifies under any key of the
//!    anchor key history, and a receipt under any pinned witness key. The
//!    two lists never stand in for each other.
//!
//! Steps 1 to 5 read no key, apart from a length check of each signature
//! and key list. So a structural change is named by its own tamper even
//! though it also breaks a signature. A change that only a signature
//! sees, such as a changed anchor `at`, a changed witness sequence or a
//! flipped signature byte, is `BadSignature { n }` of its head. A
//! signature passes only when both halves verify (I-90), through
//! [`crate::anchor::anchor_signature_verifies`] and
//! [`crate::anchor::receipt_signature_verifies`].
//!
//! An `Ok` lists every `InDoubtAbsent` record as a possible deletion
//! ([`Verified::possible_deletions`]). ADR-010 "In doubt" makes that alert
//! the detection, so an auditor run shows it without a second pass.
//!
//! A receipted prepare beyond the last row with no withdrawal is
//! `Truncated`. A view taken while an append is in flight has one, for
//! an honest chain: the witness log and the chain sit in separate
//! databases. So a live view must be quiescent, and the reader takes it
//! as [`ChainView`] states. A view of a restored or offline copy is read
//! as it is. A receipted head beyond it is then `Truncated` by design
//! (ADR-010 open point 8). A declared restore changes that for the links
//! it covers: each live prepare beyond its head that was receipted before
//! it and has no row is listed in [`Verified::lost_in_restore`] as
//! `LostInRestore { from, to, job }` (ADR-012 record of lane
//! m10/declared-restore). Without a declaration the verdict stays
//! `Truncated` or `Deleted`. A declaration signature is checked in step 6
//! under the pinned witness keys.
//!
//! Steps 4 and 5 index the witness log and the anchor rows once each, so
//! the whole check costs O(N log N) in the number of appends. Step 6
//! makes two composite checks per stored copy and key tried. A witness
//! copy equal to an `audit.anchor` row already checked is not checked
//! again, since the outcome cannot differ. The view still holds every
//! row at once. A streaming entry point for long chains is open for W2e.

use std::collections::{BTreeMap, BTreeSet};

use crate::anchor::{AnchorRow, anchor_signature_verifies, receipt_signature_verifies};
use crate::chain::{ChainId, Link, RowKind, StoredEntry, StoredRow, genesis, link, stored_hash};
use crate::witness::{Live, WitnessRecord, declaration_verifies};
use crate::{AuditError, CellId, PUBLIC_KEY_LEN, SIGNATURE_LEN};

/// A change the verifier found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// A row's stored hash or link does not match its bytes.
    Changed {
        /// The row number.
        n: u64,
    },
    /// A row number is missing inside the chain.
    Gap {
        /// The row number.
        n: u64,
    },
    /// Rows are out of order.
    Reordered {
        /// The row number.
        n: u64,
    },
    /// The witness receipted a head beyond the chain's last row.
    Truncated {
        /// The witnessed head.
        witnessed: u64,
        /// The stored length.
        have: u64,
    },
    /// An anchor does not match the chain or its receipt at its row.
    AnchorMismatch {
        /// The row number.
        n: u64,
    },
    /// An anchor or receipt signature fails, including when only one half
    /// verifies.
    BadSignature {
        /// The row number.
        n: u64,
    },
    /// A ledger entry has no chain row.
    LedgerWithoutRow {
        /// The ledger sequence.
        seq: u64,
    },
    /// A kind 1 row names a missing ledger entry.
    RowWithoutLedger {
        /// The row number.
        n: u64,
    },
    /// A ledger entry's bytes differ from the hash its row holds.
    StoredHashMismatch {
        /// The ledger sequence.
        seq: u64,
    },
    /// A prepared link at the witness has no row, no `Abort` and no
    /// `InDoubtAbsent`.
    Deleted {
        /// The row number.
        n: u64,
    },
    /// An `Abort` or `InDoubtAbsent` exists for a link that is present.
    AbortedButPresent {
        /// The row number.
        n: u64,
    },
    /// Reading (W1e): a committed row that no receipted prepare covers.
    /// ADR-010 lists no variant for it.
    Unwitnessed {
        /// The first uncovered row number.
        n: u64,
    },
}

/// A verified chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The number of verified rows.
    pub rows: u64,
    /// The `(n, link)` of every `InDoubtAbsent` record in the witness
    /// log, in witness order. Each is a `PossibleDeletion` (ADR-010 "In
    /// doubt"): the cell could not tell an abort from a deletion. A chain
    /// verifies with them, so callers and the auditor view must show
    /// them. Reading of lane W2g, for ADR-010.
    pub possible_deletions: Vec<(u64, Link)>,
    /// The receipted links that a declared restore lost, one window per
    /// declaration that lost any, in witness order (ADR-012 record of lane
    /// m10/declared-restore). A chain verifies with them, so callers and
    /// the auditor view must show them. A declaration only names the
    /// cause of a loss. It never removes the finding (I-24).
    pub lost_in_restore: Vec<LostInRestore>,
}

/// The rows a declared restore lost: `from` to `to`, by `job` (ADR-010
/// "Verifier", ADR-012 record of lane m10/declared-restore).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LostInRestore {
    /// The first lost row: the declared head plus one.
    pub from: u64,
    /// The highest lost receipted row.
    pub to: u64,
    /// The restore job that declared it.
    pub job: [u8; 16],
}

/// Everything the verifier reads for one cell and chain.
///
/// A view of a live chain is taken at a quiescent point. Otherwise the
/// prepare of an append in flight reads as `Truncated`. The reader, the
/// start-up verify (W3a), the restore drill and an auditor run follow
/// this rule (W2e obligation):
///
/// 1. In the cell database, open a transaction and take
///    `pg_advisory_xact_lock(1)`. This waits for any open append, which
///    holds that lock until its COMMIT or rollback ends.
/// 2. Check that the chain's anchorer core is idle
///    ([`crate::anchorer::Phase::Idle`]). A core that still owes an
///    abort, a chain read, an alert or an in-doubt record holds an
///    unresolved prepare. Release the lock and retry later.
/// 3. Read the witness log, then the chain, before the lock is released.
///
/// The anchorer takes the same lock in a new transaction for each abort,
/// alert and in-doubt step, so no step resolves a prepare between the
/// check and the reads. A cell that crashed with a prepare open serves
/// no view until its start-up resolution has run (ADR-010 "Start-up").
#[derive(Clone, Copy, Debug)]
pub struct ChainView<'a> {
    /// The cell.
    pub cell: CellId,
    /// The chain.
    pub chain: ChainId,
    /// The stored rows with their link column, in stored order.
    pub rows: &'a [StoredRow],
    /// The stored ledger entries. Kind 1 rows name them.
    pub ledger: &'a [StoredEntry],
    /// The rows of `audit.anchor`.
    pub anchors: &'a [AnchorRow],
    /// The witness log for this cell and chain, in witness order.
    pub witness: &'a [WitnessRecord],
    /// The chain's anchor public key history, encoded.
    pub anchor_keys: &'a [Vec<u8>],
    /// The pinned witness public keys, encoded.
    pub witness_keys: &'a [Vec<u8>],
}

/// The witness log of a check: the records of the log, then the prepares
/// that stand in for its missing end ([`verify_restored`]).
#[derive(Clone, Copy)]
struct Log<'a> {
    records: &'a [WitnessRecord],
    stored: &'a [WitnessRecord],
}

impl<'a> Log<'a> {
    fn iter(self) -> impl Iterator<Item = &'a WitnessRecord> {
        self.records.iter().chain(self.stored)
    }
}

fn tamper<T>(t: Tamper) -> Result<T, AuditError> {
    Err(AuditError::Tamper(t))
}

fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Steps 1 and 2: row order and ledger coverage. Returns the entries by
/// `seq`.
fn order_and_coverage<'a>(
    view: &ChainView<'a>,
) -> Result<BTreeMap<u64, &'a StoredEntry>, AuditError> {
    let numbers: BTreeSet<u64> = view.rows.iter().map(|r| r.row.n).collect();
    let mut expected: u64 = 0;
    for r in view.rows {
        expected = expected.saturating_add(1);
        if r.row.n != expected {
            return tamper(if numbers.contains(&expected) {
                Tamper::Reordered { n: expected }
            } else {
                Tamper::Gap { n: expected }
            });
        }
    }
    let mut entries: BTreeMap<u64, &StoredEntry> = BTreeMap::new();
    let mut duplicate: Option<u64> = None;
    for e in view.ledger {
        if entries.insert(e.seq, e).is_some() && duplicate.is_none() {
            duplicate = Some(e.seq);
        }
    }
    let mut named: BTreeSet<u64> = BTreeSet::new();
    for r in view.rows {
        if let RowKind::Ledger { seq } = r.row.kind {
            if !entries.contains_key(&seq) {
                return tamper(Tamper::RowWithoutLedger { n: r.row.n });
            }
            if !named.insert(seq) {
                return tamper(Tamper::Changed { n: r.row.n });
            }
        }
    }
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for e in view.ledger {
        if !seen.insert(e.seq) || !named.contains(&e.seq) {
            return tamper(Tamper::LedgerWithoutRow { seq: e.seq });
        }
    }
    if let Some(seq) = duplicate {
        return tamper(Tamper::LedgerWithoutRow { seq });
    }
    Ok(entries)
}

/// Step 3: stored hashes and links from genesis.
fn hashes_and_links(
    view: &ChainView<'_>,
    entries: &BTreeMap<u64, &StoredEntry>,
) -> Result<(), AuditError> {
    let mut prev = genesis(view.cell, view.chain);
    for r in view.rows {
        let row = &r.row;
        let entry = match row.kind {
            RowKind::Ledger { seq } => entries.get(&seq).copied(),
            RowKind::Event { .. } => None,
        };
        let sh = stored_hash(row.at, &row.kind, entry);
        if sh.as_ref().ok() != Some(&row.stored_hash) {
            return tamper(match row.kind {
                RowKind::Ledger { seq } => Tamper::StoredHashMismatch { seq },
                RowKind::Event { .. } => Tamper::Changed { n: row.n },
            });
        }
        let l = link(&prev, view.cell, view.chain, row);
        if l != r.link {
            return tamper(Tamper::Changed { n: row.n });
        }
        prev = l;
    }
    Ok(())
}

/// Whether the fields of an anchor row agree with each other and with
/// this cell and chain. Signatures are not read.
fn row_consistent(view: &ChainView<'_>, row: &AnchorRow) -> bool {
    let a = &row.anchor;
    let rc = &row.receipt;
    a.cell == view.cell
        && a.chain == view.chain
        && rc.cell == view.cell
        && rc.chain == view.chain
        && rc.fields.n == a.n
        && rc.fields.link == a.link
}

/// Whether a signature could verify at all: its length is the composite
/// length and some key of the history has the composite key length.
fn signature_shape(sig: &[u8], keys: &[Vec<u8>]) -> bool {
    sig.len() == SIGNATURE_LEN && keys.iter().any(|k| k.len() == PUBLIC_KEY_LEN)
}

fn signatures_shaped(view: &ChainView<'_>, row: &AnchorRow) -> bool {
    signature_shape(&row.anchor.signature, view.anchor_keys)
        && signature_shape(&row.receipt.signature, view.witness_keys)
}

/// The `(n, link)` of every receipted prepare in the witness log.
fn prepared_heads(log: Log<'_>) -> BTreeSet<(u64, Link)> {
    log.iter()
        .filter_map(|w| match w {
            WitnessRecord::Prepare(p) => Some((p.anchor.n, p.anchor.link)),
            WitnessRecord::Abort { .. }
            | WitnessRecord::InDoubtAbsent { .. }
            | WitnessRecord::RestoreDeclared(_) => None,
        })
        .collect()
}

/// The `(n, link)` of every row of `audit.anchor`.
fn anchored_heads(view: &ChainView<'_>) -> BTreeSet<(u64, Link)> {
    view.anchors
        .iter()
        .map(|a| (a.anchor.n, a.anchor.link))
        .collect()
}

/// Step 4: the anchor rows. Each lookup in the witness log is a set
/// lookup, so the step costs O(N log N) for N anchor rows.
fn anchor_rows(
    view: &ChainView<'_>,
    log: Log<'_>,
    link_at: &dyn Fn(u64) -> Option<Link>,
) -> Result<(), AuditError> {
    let have = count(view.rows.len());
    let prepared = prepared_heads(log);
    for row in view.anchors {
        let n = row.anchor.n;
        if !signatures_shaped(view, row) {
            return tamper(Tamper::BadSignature { n });
        }
        if !row_consistent(view, row) {
            return tamper(Tamper::AnchorMismatch { n });
        }
        if n > have {
            return tamper(Tamper::Truncated { witnessed: n, have });
        }
        if link_at(n) != Some(row.anchor.link) {
            return tamper(Tamper::AnchorMismatch { n });
        }
        if !prepared.contains(&(n, row.anchor.link)) {
            return tamper(Tamper::AnchorMismatch { n });
        }
    }
    Ok(())
}

/// The links that declared restores lost, and one window per declaration
/// that lost any (ADR-012 record of lane m10/declared-restore). The log
/// is read in witness order with the witness's own rule ([`Live`]). At a
/// declaration of a live head or of genesis, each live prepare beyond the
/// head with no chain row is covered by it. A declaration of any other
/// head covers nothing. A link prepared after a declaration is never
/// covered by it.
fn restore_losses(
    view: &ChainView<'_>,
    log: Log<'_>,
    link_at: &dyn Fn(u64) -> Option<Link>,
) -> (BTreeSet<(u64, Link)>, Vec<LostInRestore>) {
    let mut live = Live::new(view.cell, view.chain);
    let mut covered = BTreeSet::new();
    let mut windows = Vec::new();
    for w in log.iter() {
        if let WitnessRecord::RestoreDeclared(d) = w
            && live.accepts(&d.fields.head)
        {
            let head = d.fields.head.0;
            let mut to: Option<u64> = None;
            for (n, l) in live.beyond(head) {
                if link_at(*n) != Some(*l) {
                    covered.insert((*n, *l));
                    to = Some(to.map_or(*n, |t| t.max(*n)));
                }
            }
            if let Some(to) = to {
                windows.push(LostInRestore {
                    from: head.saturating_add(1),
                    to,
                    job: d.fields.job,
                });
            }
        }
        live.step(w);
    }
    (covered, windows)
}

/// Step 5: the witness log. Each lookup in the anchor rows is a set
/// lookup, so the step costs O(N log N) for N witness records. A missing
/// link that a declared restore covers is listed in `lost`, never as
/// `Truncated` or `Deleted`.
fn witness_log(
    view: &ChainView<'_>,
    log: Log<'_>,
    link_at: &dyn Fn(u64) -> Option<Link>,
    lost: &BTreeSet<(u64, Link)>,
) -> Result<(), AuditError> {
    for w in log.iter() {
        if let WitnessRecord::RestoreDeclared(d) = w
            && d.signature.len() != SIGNATURE_LEN
        {
            return tamper(Tamper::BadSignature { n: d.fields.head.0 });
        }
    }
    let have = count(view.rows.len());
    let anchored = anchored_heads(view);
    let withdrawn: BTreeSet<(u64, Link)> = log
        .iter()
        .filter_map(|w| match w {
            WitnessRecord::Abort { n, link } | WitnessRecord::InDoubtAbsent { n, link } => {
                Some((*n, *link))
            }
            WitnessRecord::Prepare(_) | WitnessRecord::RestoreDeclared(_) => None,
        })
        .collect();
    let mut covered: u64 = 0;
    let mut beyond: Option<u64> = None;
    for w in log.iter() {
        let WitnessRecord::Prepare(p) = w else {
            continue;
        };
        let (n, l) = (p.anchor.n, p.anchor.link);
        if !signatures_shaped(view, p) {
            return tamper(Tamper::BadSignature { n });
        }
        if !row_consistent(view, p) {
            return tamper(Tamper::AnchorMismatch { n });
        }
        let present = link_at(n) == Some(l);
        let out = withdrawn.contains(&(n, l));
        if present && out {
            return tamper(Tamper::AbortedButPresent { n });
        }
        if present {
            if !anchored.contains(&(n, l)) {
                return tamper(Tamper::AnchorMismatch { n });
            }
            covered = covered.max(n);
        } else if !out && !lost.contains(&(n, l)) {
            if n > have {
                beyond = Some(beyond.map_or(n, |b| b.max(n)));
            } else {
                return tamper(Tamper::Deleted { n });
            }
        }
    }
    if let Some(witnessed) = beyond {
        return tamper(Tamper::Truncated { witnessed, have });
    }
    if have > covered {
        return tamper(Tamper::Unwitnessed {
            n: covered.saturating_add(1),
        });
    }
    Ok(())
}

/// The `InDoubtAbsent` records of the witness log, in witness order.
fn possible_deletions(log: Log<'_>) -> Vec<(u64, Link)> {
    log.iter()
        .filter_map(|w| match w {
            WitnessRecord::InDoubtAbsent { n, link } => Some((*n, *link)),
            WitnessRecord::Prepare(_)
            | WitnessRecord::Abort { .. }
            | WitnessRecord::RestoreDeclared(_) => None,
        })
        .collect()
}

/// Whether both signatures of one stored copy verify: the anchor under the
/// anchor key history, the receipt under the pinned witness keys.
fn row_signed(view: &ChainView<'_>, row: &AnchorRow) -> bool {
    anchor_signature_verifies(&row.anchor, view.anchor_keys)
        && receipt_signature_verifies(&row.receipt, view.witness_keys)
}

/// Step 6: the signatures of every row of `audit.anchor`, then of every
/// prepare of the witness log. The first copy that fails names its head.
/// A witness copy equal to a checked `audit.anchor` row is skipped, since
/// its outcome is the same.
fn signatures(
    view: &ChainView<'_>,
    log: Log<'_>,
    declaration_keys: &[Vec<u8>],
) -> Result<(), AuditError> {
    let mut checked: BTreeMap<(u64, Link), &AnchorRow> = BTreeMap::new();
    for row in view.anchors {
        if !row_signed(view, row) {
            return tamper(Tamper::BadSignature { n: row.anchor.n });
        }
        checked
            .entry((row.anchor.n, row.anchor.link))
            .or_insert(row);
    }
    for w in log.iter() {
        let p = match w {
            WitnessRecord::Prepare(p) => p,
            WitnessRecord::RestoreDeclared(d) => {
                if !declaration_verifies(
                    view.cell,
                    view.chain,
                    d,
                    view.witness_keys,
                    declaration_keys,
                ) {
                    return tamper(Tamper::BadSignature { n: d.fields.head.0 });
                }
                continue;
            }
            WitnessRecord::Abort { .. } | WitnessRecord::InDoubtAbsent { .. } => continue,
        };
        let head = (p.anchor.n, p.anchor.link);
        if checked.get(&head).is_some_and(|c| *c == p) {
            continue;
        }
        if !row_signed(view, p) {
            return tamper(Tamper::BadSignature { n: p.anchor.n });
        }
    }
    Ok(())
}

/// Verifies one chain of one cell against its ledger entries, its anchor
/// rows, the witness log and the key histories (I-24). A live `view` is
/// taken under the read rule of [`ChainView`].
///
/// `Ok` means every row, ledger entry, anchor row and witness record is
/// consistent, every row is covered by a receipted prepare, and every
/// anchor and receipt signature verifies in both halves (I-90).
///
/// # Errors
///
/// [`AuditError::Tamper`] with the first change found, in the order of
/// the module documentation.
pub fn verify(view: &ChainView<'_>) -> Result<Verified, AuditError> {
    verify_with_declaration_keys(view, &[])
}

/// [`verify`] for a verifier that pins the restore declaration keys of a
/// SaaS control plane (ADR-012 record of lane m10/saas-declare). Every
/// declaration of the witness log must then also carry a statement that
/// verifies under one of `declaration_keys`, both halves (I-90), or the
/// chain fails with `BadSignature { n: head n }`. With no key pinned it is
/// [`verify`], the self-hosted rule.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_with_declaration_keys(
    view: &ChainView<'_>,
    declaration_keys: &[Vec<u8>],
) -> Result<Verified, AuditError> {
    let log = Log {
        records: view.witness,
        stored: &[],
    };
    verify_log(view, log, declaration_keys)
}

/// [`verify_with_declaration_keys`] with `log` in place of the view's
/// witness log, which it never reads.
fn verify_log(
    view: &ChainView<'_>,
    log: Log<'_>,
    declaration_keys: &[Vec<u8>],
) -> Result<Verified, AuditError> {
    let entries = order_and_coverage(view)?;
    hashes_and_links(view, &entries)?;
    let link_at = |n: u64| -> Option<Link> {
        let i = usize::try_from(n.checked_sub(1)?).ok()?;
        view.rows.get(i).map(|r| r.link)
    };
    anchor_rows(view, log, &link_at)?;
    let (lost, lost_in_restore) = restore_losses(view, log, &link_at);
    witness_log(view, log, &link_at, &lost)?;
    signatures(view, log, declaration_keys)?;
    Ok(Verified {
        rows: count(view.rows.len()),
        possible_deletions: possible_deletions(log),
        lost_in_restore,
    })
}

/// A restored chain checked against fetched witness copies
/// ([`verify_restored`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredCopy {
    /// The verified chain. Its `rows` counts every restored row.
    pub verified: Verified,
    /// The rows up to the common head, checked against the copies' log.
    /// The rows beyond it are checked by their stored receipts.
    pub checked: u64,
    /// The receipted prepares of the copies after the common head.
    pub later: u64,
    /// The witness time, in UTC microseconds, of the oldest of them.
    pub oldest_later: Option<i64>,
    /// The witness time, in UTC microseconds, of the oldest stored
    /// receipt beyond the common head.
    pub oldest_newer: Option<i64>,
}

/// Verifies a restored chain offline against a fetched copy of its
/// witness log (ADR-012 record of lane m10/drill-chain, row "Verdict").
///
/// The view holds the restored rows and anchor rows and the copies' log.
/// The common head is the last receipted prepare of the log whose link
/// the chain holds at its row. The log up to it is the witness log of the
/// check. Each anchor row beyond the head joins that log as the prepare
/// it records, since its receipt is the witness's own signed record. Then
/// the checks of [`verify`] run once over the whole chain. So the prepares receipted
/// after the head (`later`) and the rows beyond the copies (`checked` to
/// `verified.rows`) are expected tails, which the caller judges by their
/// times.
///
/// # Errors
///
/// [`AuditError::Tamper`] with the first change found by [`verify`];
/// `AbortedButPresent` for a withdrawal after the head of a link the chain
/// holds; `Unwitnessed { n: 1 }` for a chain with rows and no common head;
/// and `Truncated` for an empty chain beside receipted prepares.
pub fn verify_restored(view: &ChainView<'_>) -> Result<RestoredCopy, AuditError> {
    let have = count(view.rows.len());
    let link_at = |n: u64| -> Option<Link> {
        let i = usize::try_from(n.checked_sub(1)?).ok()?;
        view.rows.get(i).map(|r| r.link)
    };
    let common = view
        .witness
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, w)| match w {
            WitnessRecord::Prepare(p) if link_at(p.anchor.n) == Some(p.anchor.link) => {
                Some((i, p.anchor.n))
            }
            _ => None,
        });
    let (head, kept, after): (u64, &[WitnessRecord], &[WitnessRecord]) = match common {
        Some((i, n)) => {
            let (kept, after) = view.witness.split_at(i.saturating_add(1));
            (n, kept, after)
        }
        None if have == 0 => {
            let witnessed = view
                .witness
                .iter()
                .filter_map(|w| match w {
                    WitnessRecord::Prepare(p) => Some(p.anchor.n),
                    _ => None,
                })
                .max();
            if let Some(witnessed) = witnessed {
                return tamper(Tamper::Truncated { witnessed, have: 0 });
            }
            (0, view.witness, &[])
        }
        None => return tamper(Tamper::Unwitnessed { n: 1 }),
    };
    let mut later: u64 = 0;
    let mut oldest_later: Option<i64> = None;
    for w in after {
        match w {
            WitnessRecord::Abort { n, link } | WitnessRecord::InDoubtAbsent { n, link } => {
                if link_at(*n) == Some(*link) {
                    return tamper(Tamper::AbortedButPresent { n: *n });
                }
            }
            WitnessRecord::Prepare(p) => {
                later = later.saturating_add(1);
                let at = p.receipt.fields.received_at;
                oldest_later = Some(oldest_later.map_or(at, |o| o.min(at)));
            }
            WitnessRecord::RestoreDeclared(_) => {}
        }
    }
    let mut tail: Vec<&AnchorRow> = view.anchors.iter().filter(|a| a.anchor.n > head).collect();
    tail.sort_by_key(|a| a.anchor.n);
    let oldest_newer = tail.iter().map(|a| a.receipt.fields.received_at).min();
    // Only the rows beyond the copies are cloned, never the log.
    let stored: Vec<WitnessRecord> = tail
        .into_iter()
        .map(|a| WitnessRecord::Prepare(a.clone()))
        .collect();
    let log = Log {
        records: kept,
        stored: &stored,
    };
    let verified = verify_log(view, log, &[])?;
    Ok(RestoredCopy {
        verified,
        checked: head.min(have),
        later,
        oldest_later,
        oldest_newer,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "test code"
    )]

    use super::*;

    /// I-24, ADR-010 "In doubt": the verifier result carries every
    /// `InDoubtAbsent` record as a possible deletion, in witness order,
    /// and no `Abort` or prepare.
    #[test]
    fn i24_verifier_lists_in_doubt_records_as_possible_deletions() {
        let witness = [
            WitnessRecord::InDoubtAbsent {
                n: 2,
                link: Link([2; 32]),
            },
            WitnessRecord::Abort {
                n: 1,
                link: Link([1; 32]),
            },
            WitnessRecord::InDoubtAbsent {
                n: 1,
                link: Link([4; 32]),
            },
        ];
        let (records, stored) = witness.split_at(1);
        assert_eq!(
            possible_deletions(Log { records, stored }),
            vec![(2, Link([2; 32])), (1, Link([4; 32]))]
        );
    }

    // ADR-012 record of lane m10/declared-restore: a chain of event rows
    // with real composite anchors and receipts, a restore that cuts its
    // tail, and the declarations the witness records.

    use crate::anchor::{RECEIPT_CONTEXT, Receipt, ReceiptFields, receipt_message, sign_anchor};
    use crate::chain::ChainWriter;
    use crate::witness::{DeclarationFields, sign_declaration};
    use crate::{CompositeSigningKey, Tamper};

    struct World {
        cell: CellId,
        anchor: CompositeSigningKey,
        witness: CompositeSigningKey,
        rows: Vec<StoredRow>,
        anchors: Vec<AnchorRow>,
        log: Vec<WitnessRecord>,
        seq: u64,
        at: i64,
    }

    impl World {
        fn new() -> World {
            World::with_keys(
                fstp_crypto::composite::generate().unwrap(),
                fstp_crypto::composite::generate().unwrap(),
            )
        }

        fn with_keys(anchor: CompositeSigningKey, witness: CompositeSigningKey) -> World {
            World {
                cell: CellId([5; 16]),
                anchor,
                witness,
                rows: Vec::new(),
                anchors: Vec::new(),
                log: Vec::new(),
                seq: 0,
                at: 1_000,
            }
        }

        fn head(&self) -> (u64, Link) {
            self.rows
                .last()
                .map_or((0, crate::chain::genesis(self.cell, ChainId::App)), |r| {
                    (r.row.n, r.link)
                })
        }

        /// One committed batch of `k` event rows under one prepare.
        fn commit(&mut self, k: usize) {
            self.at += 10;
            let (n, l) = self.head();
            let mut w = ChainWriter::resume(n, l);
            for i in 0..k {
                let body = vec![u8::try_from(i).unwrap(); 3];
                let row = w
                    .append(
                        self.cell,
                        ChainId::App,
                        self.at,
                        RowKind::Event { body },
                        None,
                    )
                    .unwrap();
                self.rows.push(row);
            }
            let (n, l) = self.head();
            let anchor =
                sign_anchor(&self.anchor, self.cell, ChainId::App, n, &l, self.at).unwrap();
            self.seq += 1;
            let fields = ReceiptFields {
                n,
                link: l,
                witness_seq: self.seq,
                witness_link: Link([u8::try_from(self.seq % 256).unwrap(); 32]),
                received_at: self.at,
            };
            let message = receipt_message(self.cell, ChainId::App, &fields);
            let signature = self
                .witness
                .sign_with_context(&message, RECEIPT_CONTEXT)
                .unwrap()
                .to_bytes()
                .to_vec();
            let row = AnchorRow {
                anchor,
                receipt: Receipt {
                    cell: self.cell,
                    chain: ChainId::App,
                    fields,
                    signature,
                },
            };
            self.anchors.push(row.clone());
            self.log.push(WitnessRecord::Prepare(row));
        }

        /// A restore of the database to row `n`: the witness log stays.
        fn restore_to(&mut self, n: u64) {
            self.rows.retain(|r| r.row.n <= n);
            self.anchors.retain(|a| a.anchor.n <= n);
        }

        /// The witness records a declaration of `head` by `job`.
        fn declare_head(&mut self, head: (u64, Link), job: u8) {
            let lost_to = crate::witness::Live::of(self.cell, ChainId::App, &self.log)
                .lost_to(&head)
                .max(head.0);
            self.seq += 1;
            let fields = DeclarationFields {
                head,
                lost_to,
                job: [job; 16],
                witness_seq: self.seq,
                witness_link: Link([0xD0; 32]),
                received_at: self.at,
            };
            let d = sign_declaration(&self.witness, self.cell, ChainId::App, &fields).unwrap();
            self.log.push(WitnessRecord::RestoreDeclared(d));
        }

        fn declare(&mut self, job: u8) {
            self.declare_head(self.head(), job);
        }

        fn verify(&self) -> Result<Verified, AuditError> {
            let anchor_keys = vec![self.anchor.public_key().to_bytes().to_vec()];
            let witness_keys = vec![self.witness.public_key().to_bytes().to_vec()];
            verify(&ChainView {
                cell: self.cell,
                chain: ChainId::App,
                rows: &self.rows,
                ledger: &[],
                anchors: &self.anchors,
                witness: &self.log,
                anchor_keys: &anchor_keys,
                witness_keys: &witness_keys,
            })
        }
    }

    fn lost(from: u64, to: u64, job: u8) -> LostInRestore {
        LostInRestore {
            from,
            to,
            job: [job; 16],
        }
    }

    /// I-24, ADR-012: a restore to row 3 after rows 4 and 5 were
    /// receipted verifies once it is declared, and lists rows 4 to 5 as
    /// lost by the job. The chain then grows from the declared head and
    /// still verifies with the same finding.
    #[test]
    fn i24_declared_restore_lists_the_lost_window_and_verifies() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(1);
        w.commit(1);
        assert_eq!(w.verify().unwrap().lost_in_restore, Vec::new());
        w.restore_to(3);
        w.declare(9);
        let v = w.verify().unwrap();
        assert_eq!(v.rows, 3);
        assert_eq!(v.lost_in_restore, vec![lost(4, 5, 9)]);
        w.commit(2);
        let v = w.verify().unwrap();
        assert_eq!(v.rows, 5);
        assert_eq!(v.lost_in_restore, vec![lost(4, 5, 9)]);
    }

    /// I-24, ADR-012: without a declaration the verdicts stay `Truncated`,
    /// and `Deleted` once the chain grows over a lost row.
    #[test]
    fn i24_declared_restore_absent_keeps_truncated_and_deleted() {
        let mut w = World::new();
        w.commit(3);
        w.commit(1);
        w.commit(1);
        w.restore_to(3);
        assert_eq!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::Truncated {
                witnessed: 5,
                have: 3
            }))
        );
        w.commit(1);
        assert_eq!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::Deleted { n: 4 }))
        );
    }

    /// I-24, ADR-012: a declaration covers only links receipted before it.
    /// Rows cut after it are `Truncated`, and rows cut below its head are
    /// never covered.
    #[test]
    fn i24_declared_restore_covers_only_links_receipted_before_it() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(1);
        w.restore_to(3);
        w.declare(1);
        w.commit(1);
        w.commit(1);
        w.restore_to(4);
        assert_eq!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::Truncated {
                witnessed: 5,
                have: 4
            }))
        );
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(1);
        w.restore_to(3);
        w.declare(1);
        w.restore_to(2);
        assert!(matches!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::Truncated { .. }))
        ));
    }

    /// I-24, ADR-012: a declaration of a head the witness never receipted
    /// covers nothing, and a changed declaration signature is
    /// `BadSignature` of its head.
    #[test]
    fn i24_declared_restore_needs_a_live_head_and_a_good_signature() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.restore_to(2);
        w.declare_head((2, Link([0xEE; 32])), 3);
        assert!(matches!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::Truncated { .. }))
        ));
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.restore_to(2);
        w.declare(3);
        if let Some(WitnessRecord::RestoreDeclared(d)) = w.log.last_mut() {
            d.signature[7] ^= 1;
        }
        assert_eq!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::BadSignature { n: 2 }))
        );
    }

    /// I-24, ADR-012: two restores keep two findings, each named by its
    /// own job, and a restore to genesis loses every row.
    #[test]
    fn i24_declared_restore_keeps_one_finding_per_restore() {
        let mut w = World::new();
        w.commit(1);
        w.commit(1);
        w.commit(1);
        w.restore_to(2);
        w.declare(1);
        w.commit(1);
        w.commit(1);
        w.restore_to(3);
        w.declare(2);
        let v = w.verify().unwrap();
        assert_eq!(v.lost_in_restore, vec![lost(3, 3, 1), lost(4, 4, 2)]);
        let mut w = World::new();
        w.commit(2);
        w.restore_to(0);
        w.declare(4);
        assert_eq!(w.verify().unwrap().lost_in_restore, vec![lost(1, 2, 4)]);
    }

    // ADR-012 record of lane m10/drill-chain: the restore drill's offline
    // check of a restored chain against fetched witness copies.

    impl World {
        fn restored(&self) -> Result<RestoredCopy, AuditError> {
            let anchor_keys = vec![self.anchor.public_key().to_bytes().to_vec()];
            let witness_keys = vec![self.witness.public_key().to_bytes().to_vec()];
            verify_restored(&ChainView {
                cell: self.cell,
                chain: ChainId::App,
                rows: &self.rows,
                ledger: &[],
                anchors: &self.anchors,
                witness: &self.log,
                anchor_keys: &anchor_keys,
                witness_keys: &witness_keys,
            })
        }

        fn received_at(&self, n: u64) -> i64 {
            self.log
                .iter()
                .find_map(|r| match r {
                    WitnessRecord::Prepare(p) if p.anchor.n == n => {
                        Some(p.receipt.fields.received_at)
                    }
                    _ => None,
                })
                .unwrap()
        }
    }

    /// ADR-012 record of lane m10/drill-chain, row "Verdict": a restored
    /// copy equal to the witness copies is checked in full, with no tail.
    #[test]
    fn adr012_dc_restored_copy_equal_to_the_copies_is_clean() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(2);
        let r = w.restored().unwrap();
        assert_eq!(r.verified, w.verify().unwrap());
        assert_eq!(r.verified.rows, 5);
        assert_eq!(r.checked, 5);
        assert_eq!((r.later, r.oldest_later, r.oldest_newer), (0, None, None));
        let empty = World::new();
        let r = empty.restored().unwrap();
        assert_eq!((r.verified.rows, r.checked, r.later), (0, 0, 0));
    }

    /// ADR-012 record of lane m10/drill-chain, row "Expected gap": receipts
    /// after the restored head are counted as later, with the oldest one's
    /// time, where the plain verifier reads `Truncated` (I-24).
    #[test]
    fn adr012_dc_restored_copy_behind_the_copies_counts_later_receipts() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(1);
        w.commit(1);
        let fourth = w.received_at(4);
        w.restore_to(3);
        assert!(matches!(
            w.verify(),
            Err(AuditError::Tamper(Tamper::Truncated { .. }))
        ));
        let r = w.restored().unwrap();
        assert_eq!((r.verified.rows, r.checked), (3, 3));
        assert_eq!((r.later, r.oldest_later), (2, Some(fourth)));
        assert_eq!(r.oldest_newer, None);
    }

    /// ADR-012 record of lane m10/drill-chain, row "Verdict": restored rows
    /// beyond the copies are checked by the receipts their anchor rows
    /// hold, and counted as newer, where the plain verifier reads an
    /// anchor without its prepare (I-24).
    #[test]
    fn adr012_dc_restored_copy_ahead_of_the_copies_checks_stored_receipts() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(1);
        let third = w.received_at(3);
        w.log.truncate(1);
        assert!(w.verify().is_err());
        let r = w.restored().unwrap();
        assert_eq!((r.verified.rows, r.checked), (4, 2));
        assert_eq!((r.later, r.oldest_later), (0, None));
        assert_eq!(r.oldest_newer, Some(third));
        // A changed byte of a stored receipt beyond the copies fails.
        let mut bad = World::new();
        bad.commit(1);
        bad.commit(1);
        bad.log.truncate(1);
        bad.anchors[1].receipt.signature[5] ^= 1;
        assert_eq!(
            bad.restored(),
            Err(AuditError::Tamper(Tamper::BadSignature { n: 2 }))
        );
        // A row beyond the copies with no stored receipt fails.
        let mut bare = World::new();
        bare.commit(1);
        bare.commit(1);
        bare.log.truncate(1);
        bare.anchors.truncate(1);
        assert_eq!(
            bare.restored(),
            Err(AuditError::Tamper(Tamper::Unwitnessed { n: 2 }))
        );
    }

    /// ADR-012 record of lane m10/drill-chain, row "Findings": a changed
    /// row, a deletion, a withdrawn link that is present, and a chain
    /// with no head in common with the copies each fail (I-24).
    #[test]
    fn adr012_dc_restored_copy_findings_fail() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.restore_to(2);
        if let RowKind::Event { body } = &mut w.rows[0].row.kind {
            body[0] ^= 1;
        }
        assert_eq!(
            w.restored(),
            Err(AuditError::Tamper(Tamper::Changed { n: 1 }))
        );
        // The chain grew over a receipted row without a declaration.
        let mut w = World::new();
        w.commit(1);
        w.commit(1);
        w.restore_to(1);
        w.commit(1);
        assert_eq!(
            w.restored(),
            Err(AuditError::Tamper(Tamper::Deleted { n: 2 }))
        );
        // An abort after the head of a row the chain holds.
        let mut w = World::new();
        w.commit(1);
        w.commit(1);
        let (n, link) = w.head();
        w.log.push(WitnessRecord::Abort { n, link });
        assert_eq!(
            w.restored(),
            Err(AuditError::Tamper(Tamper::AbortedButPresent { n: 2 }))
        );
        // Rows and no receipted prepare in common.
        let mut w = World::new();
        w.commit(2);
        w.log.clear();
        assert_eq!(
            w.restored(),
            Err(AuditError::Tamper(Tamper::Unwitnessed { n: 1 }))
        );
        // No row beside receipted prepares.
        let mut w = World::new();
        w.commit(2);
        w.restore_to(0);
        assert_eq!(
            w.restored(),
            Err(AuditError::Tamper(Tamper::Truncated {
                witnessed: 2,
                have: 0
            }))
        );
    }

    /// ADR-012 record of lane m10/drill-chain, row "Findings": a declared
    /// restore's lost window is listed, never a failure.
    #[test]
    fn adr012_dc_restored_copy_lists_declared_losses() {
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(1);
        w.commit(1);
        w.restore_to(3);
        w.declare(9);
        w.commit(1);
        let r = w.restored().unwrap();
        assert_eq!(r.verified.lost_in_restore, vec![lost(4, 5, 9)]);
        assert_eq!((r.verified.rows, r.checked, r.later), (4, 4, 0));
    }

    /// [`verify_restored`] as first written: it copies the log up to the
    /// head and adds the anchor rows beyond it, then runs [`verify`]. The
    /// reference for the same findings on the same input.
    fn restored_by_copy(view: &ChainView<'_>) -> Result<RestoredCopy, AuditError> {
        let have = count(view.rows.len());
        let link_at = |n: u64| -> Option<Link> {
            let i = usize::try_from(n.checked_sub(1)?).ok()?;
            view.rows.get(i).map(|r| r.link)
        };
        let common = view.witness.iter().rposition(
            |w| matches!(w, WitnessRecord::Prepare(p) if link_at(p.anchor.n) == Some(p.anchor.link)),
        );
        let witnessed = |w: &WitnessRecord| match w {
            WitnessRecord::Prepare(p) => Some(p.anchor.n),
            _ => None,
        };
        let (head, kept, after) = match common {
            Some(i) => {
                let (kept, after) = view.witness.split_at(i + 1);
                (witnessed(&kept[i]).unwrap(), kept, after)
            }
            None if have == 0 => match view.witness.iter().filter_map(witnessed).max() {
                Some(witnessed) => return tamper(Tamper::Truncated { witnessed, have: 0 }),
                None => (0, view.witness, &[][..]),
            },
            None => return tamper(Tamper::Unwitnessed { n: 1 }),
        };
        let mut times = Vec::new();
        for w in after {
            match w {
                WitnessRecord::Abort { n, link } | WitnessRecord::InDoubtAbsent { n, link } => {
                    if link_at(*n) == Some(*link) {
                        return tamper(Tamper::AbortedButPresent { n: *n });
                    }
                }
                WitnessRecord::Prepare(p) => times.push(p.receipt.fields.received_at),
                WitnessRecord::RestoreDeclared(_) => {}
            }
        }
        let mut log = kept.to_vec();
        let mut tail: Vec<AnchorRow> = view.anchors.to_vec();
        tail.retain(|a| a.anchor.n > head);
        tail.sort_by_key(|a| a.anchor.n);
        let oldest_newer = tail.iter().map(|a| a.receipt.fields.received_at).min();
        log.extend(tail.into_iter().map(WitnessRecord::Prepare));
        let verified = verify(&ChainView {
            witness: &log,
            ..*view
        })?;
        Ok(RestoredCopy {
            verified,
            checked: head.min(have),
            later: count(times.len()),
            oldest_later: times.into_iter().min(),
            oldest_newer,
        })
    }

    /// One random change to a restored chain or its witness copies.
    fn change(g: &mut fstp_prop::Gen, w: &mut World) {
        fn index<T>(g: &mut fstp_prop::Gen, v: &[T]) -> Option<usize> {
            (!v.is_empty()).then(|| g.usize_in(0..=v.len() - 1))
        }
        let in_log = index(g, &w.log);
        let in_anchors = index(g, &w.anchors);
        let in_rows = index(g, &w.rows);
        match (g.u8_in(0..=10), in_log, in_anchors, in_rows) {
            // The copies end earlier than the restored chain.
            (0, Some(i), ..) => w.log.truncate(i),
            (1, Some(i), ..) => drop(w.log.remove(i)),
            (2, Some(i), ..) => {
                let (n, link) = match &w.log[i] {
                    WitnessRecord::Prepare(p) => (p.anchor.n, p.anchor.link),
                    _ => w.head(),
                };
                let at = g.usize_in(0..=w.log.len());
                let r = if g.bool() {
                    WitnessRecord::Abort { n, link }
                } else {
                    WitnessRecord::InDoubtAbsent { n, link }
                };
                w.log.insert(at, r);
            }
            (3, Some(i), ..) => match &mut w.log[i] {
                WitnessRecord::Prepare(p) => p.receipt.signature[9] ^= 1,
                WitnessRecord::RestoreDeclared(d) => d.signature[9] ^= 1,
                WitnessRecord::Abort { n, .. } | WitnessRecord::InDoubtAbsent { n, .. } => *n += 1,
            },
            (4, Some(i), ..) => {
                if let WitnessRecord::Prepare(p) = &mut w.log[i] {
                    p.anchor.link.0[3] ^= 1;
                }
            }
            (5, _, Some(i), _) => drop(w.anchors.remove(i)),
            (6, _, Some(i), _) => w.anchors[i].receipt.fields.received_at += 1,
            (7, _, Some(i), _) => w.anchors.swap(0, i),
            (8, _, _, Some(i)) => w.rows[i].link.0[0] ^= 1,
            (9, _, _, Some(i)) => drop(w.rows.remove(i)),
            _ => {
                let n = g.u64_in(0..=w.head().0);
                w.restore_to(n);
            }
        }
    }

    /// I-24, ADR-012 record of lane m10/drill-chain, row "Verdict": on
    /// random restored chains, whole or changed, the check gives the same
    /// verdict, counts and times as the reference that copies the log.
    #[test]
    fn i24_adr012_dc_restored_copy_verdict_equals_the_copying_reference() {
        let key = || {
            let key = fstp_crypto::composite::generate().unwrap();
            key.to_bytes().unwrap().to_vec()
        };
        let (anchor, witness) = (key(), key());
        let config = fstp_prop::Config {
            cases: 96,
            ..fstp_prop::Config::default()
        };
        let name = "i24_adr012_dc_restored_copy_verdict";
        fstp_prop::check_with(name, config.with_env(), |g| {
            let mut w = World::with_keys(
                CompositeSigningKey::from_bytes(&anchor).unwrap(),
                CompositeSigningKey::from_bytes(&witness).unwrap(),
            );
            for _ in 0..g.usize_in(0..=5) {
                w.commit(g.usize_in(1..=3));
                if g.weighted(&[3, 1]) == 1 {
                    let n = g.u64_in(0..=w.head().0);
                    w.restore_to(n);
                    w.declare(4);
                }
            }
            for _ in 0..g.usize_in(0..=3) {
                change(g, &mut w);
            }
            let anchor_keys = vec![w.anchor.public_key().to_bytes().to_vec()];
            let witness_keys = vec![w.witness.public_key().to_bytes().to_vec()];
            let view = ChainView {
                cell: w.cell,
                chain: ChainId::App,
                rows: &w.rows,
                ledger: &[],
                anchors: &w.anchors,
                witness: &w.log,
                anchor_keys: &anchor_keys,
                witness_keys: &witness_keys,
            };
            fstp_prop::prop_assert_eq!(verify_restored(&view), restored_by_copy(&view));
            Ok(())
        });
    }

    /// The views of `w` under `declaration_keys`.
    fn verify_saas(w: &World, declaration_keys: &[Vec<u8>]) -> Result<Verified, AuditError> {
        let anchor_keys = vec![w.anchor.public_key().to_bytes().to_vec()];
        let witness_keys = vec![w.witness.public_key().to_bytes().to_vec()];
        verify_with_declaration_keys(
            &ChainView {
                cell: w.cell,
                chain: ChainId::App,
                rows: &w.rows,
                ledger: &[],
                anchors: &w.anchors,
                witness: &w.log,
                anchor_keys: &anchor_keys,
                witness_keys: &witness_keys,
            },
            declaration_keys,
        )
    }

    /// Adds the statement signature of `key` to the last declaration.
    fn state_last(w: &mut World, key: &CompositeSigningKey) {
        let cell = w.cell;
        if let Some(WitnessRecord::RestoreDeclared(d)) = w.log.last_mut() {
            let st = crate::witness::RestoreStatement::of(cell, ChainId::App, &d.fields);
            d.statement = Some(crate::witness::sign_statement(key, &st).unwrap());
        }
    }

    /// I-24, ADR-012 record of lane m10/saas-declare: a SaaS declaration,
    /// with a statement under the restore declaration key, verifies under
    /// the pinned key and lists the lost window. The same log verifies
    /// with no key pinned, as a self-hosted one does.
    #[test]
    fn i24_saas_declared_restore_verifies_under_the_declaration_key() {
        let control = fstp_crypto::composite::generate().unwrap();
        let keys = vec![control.public_key().to_bytes().to_vec()];
        let mut w = World::new();
        w.commit(2);
        w.commit(1);
        w.commit(2);
        w.restore_to(3);
        w.declare(6);
        state_last(&mut w, &control);
        let v = verify_saas(&w, &keys).unwrap();
        assert_eq!(v.lost_in_restore, vec![lost(4, 5, 6)]);
        assert_eq!(w.verify().unwrap().lost_in_restore, vec![lost(4, 5, 6)]);
    }

    /// I-24, I-90, ADR-012 record of lane m10/saas-declare: with the
    /// restore declaration key pinned, a declaration with no statement, a
    /// statement signed by another key, or a changed statement byte is
    /// `BadSignature` of its head. A forged declaration never names the
    /// lost window.
    #[test]
    fn i24_saas_forged_or_wrongly_signed_declaration_is_refused() {
        let control = fstp_crypto::composite::generate().unwrap();
        let keys = vec![control.public_key().to_bytes().to_vec()];
        let other = fstp_crypto::composite::generate().unwrap();
        let bad = Err(AuditError::Tamper(Tamper::BadSignature { n: 3 }));
        let base = {
            let mut w = World::new();
            w.commit(3);
            w.commit(1);
            w.restore_to(3);
            w.declare(2);
            w
        };
        // The console form under a SaaS pin.
        assert_eq!(verify_saas(&base, &keys), bad);
        // Another key, as a forger without the declaration key would sign.
        let mut w = base;
        state_last(&mut w, &other);
        assert_eq!(verify_saas(&w, &keys), bad);
        // The witness's own key does not stand in for it.
        let witness = fstp_crypto::composite::generate().unwrap();
        state_last(&mut w, &witness);
        assert_eq!(verify_saas(&w, &keys), bad);
        // A changed statement byte.
        state_last(&mut w, &control);
        assert!(verify_saas(&w, &keys).is_ok());
        if let Some(WitnessRecord::RestoreDeclared(d)) = w.log.last_mut()
            && let Some(s) = d.statement.as_mut()
        {
            s[3000] ^= 1;
        }
        assert_eq!(verify_saas(&w, &keys), bad);
    }
}
