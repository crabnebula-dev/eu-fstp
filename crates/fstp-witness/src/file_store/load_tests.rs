//! The chain file loader against a reference (I-24, ADR-010 "Self-hosted
//! witness"): the reference decodes the whole file, then every record,
//! then replays them, and the loader must give the same chain or the same
//! refusal for every file, honest or changed.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code asserts on known-good values"
)]

use fstp_audit::anchor::{Anchor, Receipt, ReceiptFields};
use fstp_audit::chain::{genesis, link_of};
use fstp_audit::witness::{
    Declaration, DeclarationFields, Live, WitnessRecord, declaration_link, witness_genesis,
    witness_link,
};
use fstp_audit::{CellId, ChainId, Link, SIGNATURE_LEN};
use fstp_prop::{Gen, check, prop_assert_eq};

use super::*;

const CELL: CellId = CellId([0x25; 16]);
const CHAIN: ChainId = ChainId::App;

/// The loader of a whole file in three passes, each over every record.
/// Its refusal is the first pass that fails: the framing and the
/// sequences, then the first record that does not read, then the first
/// link that does not recompute.
fn load_whole(bytes: &[u8]) -> Result<LoadedChain, StoreError> {
    let records = load_file_store(bytes).map_err(|_| corrupt("chain file"))?;
    let stored = records
        .iter()
        .map(|r| read_chain_record(CELL, CHAIN, r.witness_seq, &r.bytes))
        .collect::<Result<Vec<_>, _>>()?;
    crate::store::replay(CELL, CHAIN, stored)
}

/// An honest chain file, one framed record per entry. The loader reads no
/// signature, so each is zero bytes.
struct Writer {
    records: Vec<Vec<u8>>,
    confirmed: (u64, Link),
    outstanding: Option<(u64, Link)>,
    seq: u64,
    head: Link,
    live: Live,
}

impl Writer {
    fn new() -> Writer {
        Writer {
            records: Vec::new(),
            confirmed: (0, genesis(CELL, CHAIN)),
            outstanding: None,
            seq: 0,
            head: witness_genesis(CELL, CHAIN),
            live: Live::new(CELL, CHAIN),
        }
    }

    fn push(&mut self, bytes: Vec<u8>, head: Link, r: &WitnessRecord) {
        let framed = encode_file_record(
            self.seq,
            &FileRecord {
                witness_seq: self.seq + 1,
                bytes,
            },
        );
        self.records.push(framed.unwrap());
        self.seq += 1;
        self.head = head;
        self.live.step(r);
    }

    fn prepare(&mut self, hashes: &[u8]) {
        let prev = self.outstanding.unwrap_or(self.confirmed);
        let stored_hashes: Vec<[u8; 32]> = hashes.iter().map(|b| [*b; 32]).collect();
        let (mut n, mut link) = prev;
        for h in &stored_hashes {
            n += 1;
            link = link_of(&link, CELL, CHAIN, n, h);
        }
        let seq = self.seq + 1;
        let head = witness_link(&self.head, CELL, CHAIN, RecordKind::Prepare, seq, n, &link);
        let anchor = Anchor {
            cell: CELL,
            chain: CHAIN,
            n,
            link,
            at: 5,
            signature: vec![0; SIGNATURE_LEN],
        };
        let row = AnchorRow {
            anchor: anchor.clone(),
            receipt: Receipt {
                cell: CELL,
                chain: CHAIN,
                fields: ReceiptFields {
                    n,
                    link,
                    witness_seq: seq,
                    witness_link: head,
                    received_at: 6,
                },
                signature: vec![0; SIGNATURE_LEN],
            },
        };
        let p = Prepare {
            prev,
            stored_hashes,
            anchor,
        };
        let bytes = prepare_record(&p, &row).unwrap();
        self.confirmed = prev;
        self.outstanding = Some((n, link));
        self.push(bytes, head, &WitnessRecord::Prepare(row));
    }

    /// Withdraws the outstanding prepare. Without one it writes nothing.
    fn withdraw(&mut self, in_doubt: bool) {
        let Some((n, link)) = self.outstanding.take() else {
            return;
        };
        let (cell, chain) = (CELL, CHAIN);
        let (kind, message, record) = if in_doubt {
            (
                RecordKind::InDoubtAbsent,
                WitnessMessage::InDoubtAbsent {
                    cell,
                    chain,
                    n,
                    link,
                },
                WitnessRecord::InDoubtAbsent { n, link },
            )
        } else {
            (
                RecordKind::Abort,
                WitnessMessage::Abort {
                    cell,
                    chain,
                    n,
                    link,
                },
                WitnessRecord::Abort { n, link },
            )
        };
        let head = witness_link(&self.head, CELL, CHAIN, kind, self.seq + 1, n, &link);
        let mut bytes = encode_witness_message(&message).unwrap();
        bytes.extend_from_slice(&7i64.to_be_bytes());
        bytes.extend_from_slice(&head.0);
        self.push(bytes, head, &record);
    }

    /// Declares a restore to genesis, which every chain accepts.
    fn declare(&mut self) {
        let to = (0, genesis(CELL, CHAIN));
        let (lost_to, job, seq) = (self.live.lost_to(&to), [9; 16], self.seq + 1);
        let head = declaration_link(&self.head, CELL, CHAIN, seq, &to, lost_to, &job);
        let d = Declaration {
            fields: DeclarationFields {
                head: to,
                lost_to,
                job,
                witness_seq: seq,
                witness_link: head,
                received_at: 8,
            },
            signature: vec![0; SIGNATURE_LEN],
            statement: None,
        };
        let bytes = encode_declaration_record(CELL, CHAIN, &d).unwrap();
        self.confirmed = to;
        self.outstanding = None;
        self.push(bytes, head, &WitnessRecord::RestoreDeclared(d));
    }

    fn file(&self) -> Vec<u8> {
        self.records.concat()
    }
}

/// Two prepares, an abort, a prepare, a declaration and a last prepare.
fn every_kind() -> Writer {
    let mut w = Writer::new();
    w.prepare(&[1, 2]);
    w.prepare(&[3]);
    w.withdraw(false);
    w.prepare(&[4]);
    w.declare();
    w.prepare(&[5]);
    w
}

/// A source that gives at most 5 bytes at a time and is interrupted before
/// each of them.
struct Slow<'a>(&'a [u8], bool);

impl std::io::Read for Slow<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.1 = !self.1;
        if self.1 {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let n = out.len().min(5);
        self.0.read(&mut out[..n])
    }
}

/// I-24: a source that gives a few bytes at a time loads the same chain,
/// and one that fails to read is unavailable, never a shorter chain.
#[test]
fn i24_chain_file_from_a_slow_or_failing_source() {
    struct Fails;
    impl std::io::Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::Other.into())
        }
    }
    let w = every_kind();
    let file = w.file();
    let got = load_chain_from(CELL, CHAIN, Slow(&file, false));
    assert_eq!(got, load_whole(&file));
    assert!(got.is_ok());
    let first = w.records[0].len();
    for read in [0, 5, 12, 40, first, first + 12] {
        assert_eq!(
            load_chain_from(CELL, CHAIN, file[..read].chain(Fails)),
            Err(StoreError::Unavailable("store file")),
            "after {read} bytes"
        );
    }
}

/// `bytes` through the public loader, and through a store directory as at
/// a witness start and at first use. All answers must agree.
fn load(bytes: &[u8]) -> Result<LoadedChain, StoreError> {
    let got = load_chain_file(CELL, CHAIN, bytes);
    let tag = fstp_crypto::random_array::<8>().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "fstp-witness-load-{:016x}",
        u64::from_be_bytes(tag)
    ));
    let mut store = FileStore::open(&dir).unwrap();
    store.register_cell(CELL, b"synthetic ca", 1).unwrap();
    std::fs::write(dir.join(chain_file_name(CELL, CHAIN)), bytes).unwrap();
    let used = store.load_chain(CELL, CHAIN);
    let opened = FileStore::open(&dir).map(|_| ());
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(used, got, "the store file loads as its bytes do");
    assert_eq!(opened, got.as_ref().map(|_| ()).map_err(|e| *e));
    got
}

fn refusal(bytes: &[u8]) -> StoreError {
    let got = load(bytes);
    assert_eq!(got, load_whole(bytes));
    got.unwrap_err()
}

/// I-24, ADR-010 "Self-hosted witness": a file cut anywhere inside a
/// record is refused as a chain file, and a file cut exactly between two
/// records holds the records before the cut.
#[test]
fn i24_chain_file_cut_inside_a_record_is_refused() {
    let w = every_kind();
    let file = w.file();
    let whole = load(&file).unwrap();
    assert_eq!(whole.log.len(), 6);
    assert_eq!(whole, load_whole(&file).unwrap());
    let mut start = 0;
    for (i, r) in w.records.iter().enumerate() {
        let kept = load(&file[..start]).unwrap();
        assert_eq!(kept.log, whole.log[..i], "cut before record {i}");
        assert_eq!(kept.state.seq, u64::try_from(i).unwrap());
        for cut in [1, 7, 8, 11, 12, 13, r.len() / 2, r.len() - 1] {
            assert_eq!(
                refusal(&file[..start + cut]),
                StoreError::Corrupt("chain file"),
                "record {i} cut at {cut}"
            );
        }
        start += r.len();
    }
}

/// I-24: a record missing within the kept sequence is refused, the first
/// one included, and so are two records in the wrong order, a repeated
/// record and a length over the record limit.
#[test]
fn i24_chain_file_with_a_missing_or_moved_record_is_refused() {
    let w = every_kind();
    let gap = StoreError::Corrupt("chain file");
    for i in 0..w.records.len() - 1 {
        let mut missing = w.records.clone();
        missing.remove(i);
        assert_eq!(refusal(&missing.concat()), gap, "record {i} missing");
        let mut swapped = w.records.clone();
        swapped.swap(i, i + 1);
        assert_eq!(refusal(&swapped.concat()), gap, "record {i} moved");
        let mut twice = w.records.clone();
        twice.insert(i, w.records[i].clone());
        assert_eq!(refusal(&twice.concat()), gap, "record {i} repeated");
    }
    let mut long = w.file();
    let over = u32::try_from(MAX_FILE_RECORD_LEN + 1).unwrap();
    long[8..12].copy_from_slice(&over.to_be_bytes());
    assert_eq!(refusal(&long), gap);
}

/// I-24: a changed record is refused with the error of what it breaks. A
/// fault of the framing is named before a record that does not read, and
/// that before a link that does not recompute, wherever each one sits.
#[test]
fn i24_chain_file_with_a_changed_record_is_refused() {
    let w = every_kind();
    let flip = |file: &mut [u8], record: usize, from_end: usize| {
        let end: usize = w.records[..=record].iter().map(Vec::len).sum();
        file[end - from_end] ^= 1;
    };
    // In a prepare, the receipt's witness link ends 8 bytes before its
    // signature, and the message starts after 12 bytes of framing.
    let witness_link_byte = SIGNATURE_LEN + 8 + 1;
    let mut link = w.file();
    flip(&mut link, 0, witness_link_byte);
    assert_eq!(refusal(&link), StoreError::Corrupt("witness link"));
    let mut withdrawal = w.file();
    flip(&mut withdrawal, 2, 1);
    assert_eq!(refusal(&withdrawal), StoreError::Corrupt("withdrawal"));
    let mut declared = w.file();
    flip(&mut declared, 4, witness_link_byte);
    assert_eq!(refusal(&declared), StoreError::Corrupt("declaration"));
    let mut version = w.file();
    version[12] ^= 1;
    assert_eq!(refusal(&version), StoreError::Corrupt("prepare record"));
    // The same, and the file cut in a later record.
    version.pop();
    assert_eq!(refusal(&version), StoreError::Corrupt("chain file"));

    // A broken link in record 0 and an unreadable last record.
    let mut both = link.clone();
    let last = w.records[5].len();
    flip(&mut both, 5, last - 12);
    assert_eq!(refusal(&both), StoreError::Corrupt("prepare record"));
    // The same, and the file cut in its last record.
    both.pop();
    assert_eq!(refusal(&both), StoreError::Corrupt("chain file"));
}

/// One change to the records or to the bytes of a file.
fn tamper(g: &mut Gen, records: &mut Vec<Vec<u8>>) {
    if records.is_empty() {
        records.push(g.bytes(0..=40));
        return;
    }
    let i = g.usize_in(0..=records.len() - 1);
    let len = records[i].len();
    match g.u8_in(0..=8) {
        0 if len > 0 => {
            let at = g.usize_in(0..=len - 1);
            records[i][at] ^= g.u8_in(1..=255);
        }
        // Near the start: the framing and the message fields.
        1 if len > 0 => {
            let at = g.usize_in(0..=(len - 1).min(140));
            records[i][at] ^= g.u8_in(1..=255);
        }
        // The fields before the last signature, or the suffix.
        2 if len > SIGNATURE_LEN + 110 => {
            let at = len - SIGNATURE_LEN - g.usize_in(1..=110);
            records[i][at] ^= g.u8_in(1..=255);
        }
        3 => records[i].truncate(g.usize_in(0..=len)),
        4 => drop(records.remove(i)),
        5 => {
            let j = g.usize_in(0..=records.len() - 1);
            records.swap(i, j);
        }
        6 => records.insert(i, records[i].clone()),
        7 => records.truncate(i),
        _ => records.push(g.bytes(0..=40)),
    }
}

/// I-24: on random chains with up to three random changes, the loader
/// gives exactly the chain or the refusal of the three-pass reference.
#[test]
fn i24_chain_file_loads_as_the_whole_file_reference_does() {
    check("i24_chain_file_loads_as_the_reference", |g| {
        let mut w = Writer::new();
        for _ in 0..g.usize_in(0..=7) {
            match g.weighted(&[6, 2, 1]) {
                0 => {
                    let hashes = g.bytes(1..=3);
                    w.prepare(&hashes);
                }
                1 => {
                    let in_doubt = g.bool();
                    w.withdraw(in_doubt);
                }
                _ => w.declare(),
            }
        }
        let mut records = w.records;
        let changes = g.usize_in(0..=3);
        for _ in 0..changes {
            tamper(g, &mut records);
        }
        let file = records.concat();
        let got = load(&file);
        prop_assert_eq!(got, load_whole(&file));
        if changes == 0 {
            prop_assert_eq!(got.map(|l| l.log.len()), Ok(records.len()));
        }
        Ok(())
    });
}
