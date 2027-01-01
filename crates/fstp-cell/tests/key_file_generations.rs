//! The ledger key generations of the cell key file at its bounds (ADR-004
//! record of lane L4: every start draws one, and none is dropped or used
//! again).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code asserts on known-good values"
)]

use fstp_cell::keyfile::{self, Generation, KeyBody, KeyFile, KeyFileError, MAX_GENERATIONS};
use fstp_custody::copies::{self, CopyId, CopyRecord};
use fstp_custody::{
    Aad, Custody, CustodyError, DestroyReceipt, EcdsaSignature, Refusal, RootLabel, RootRef,
    SealKey, SignKeyRef, UsageCursor, UsagePage, WrappedSealKey,
};
use fstp_rt::tokio::TokioRuntime;
use zeroize::Zeroizing;

const CELL: [u8; 16] = [7; 16];
const SEAL: [u8; 32] = [0x5e; 32];

/// The generations the file held at most before the bound was raised.
const FULL_BEFORE: usize = 4096;

/// Custody that unwraps one fixed seal key and refuses the rest.
struct OneSeal;

const REFUSED: CustodyError = CustodyError::Refused(Refusal::Internal);

impl Custody for OneSeal {
    async fn create_root(&self, _: RootLabel) -> Result<RootRef, CustodyError> {
        Err(REFUSED)
    }
    async fn wrap(
        &self,
        _: &RootRef,
        _: &SealKey,
        _: &Aad,
    ) -> Result<WrappedSealKey, CustodyError> {
        Err(REFUSED)
    }
    async fn unwrap(
        &self,
        _: &RootRef,
        _: &WrappedSealKey,
        _: &Aad,
    ) -> Result<SealKey, CustodyError> {
        Ok(SealKey::from_bytes(SEAL))
    }
    async fn destroy(&self, _: &RootRef) -> Result<DestroyReceipt, CustodyError> {
        Err(REFUSED)
    }
    async fn sign(&self, _: &SignKeyRef, _: &[u8; 32]) -> Result<EcdsaSignature, CustodyError> {
        Err(REFUSED)
    }
    async fn usage_since(&self, _: &RootRef, _: UsageCursor) -> Result<UsagePage, CustodyError> {
        Err(REFUSED)
    }
}

/// Generation `ix`, with an id and a key that name it.
fn generation(ix: u32) -> Generation {
    let mut dek = [0xd0; 16];
    dek[..4].copy_from_slice(&ix.to_be_bytes());
    let mut key = Zeroizing::new([0xe0; 32]);
    key[..4].copy_from_slice(&ix.to_be_bytes());
    Generation {
        key_ix: ix,
        dek,
        key,
    }
}

/// A body that holds generations 1 to `n`.
fn body(n: usize) -> KeyBody {
    let mut b = KeyBody::generate().unwrap();
    b.generations = (1..=u32::try_from(n).unwrap()).map(generation).collect();
    b
}

fn sealed(b: &KeyBody) -> Result<Vec<u8>, KeyFileError> {
    let template = KeyFile {
        cell: CELL,
        epoch: keyfile::ROOT_EPOCH,
        handle: b"handle".to_vec(),
        wrapped: vec![0x5a; 60],
        nonce: [0; 12],
        sealed: Vec::new(),
    };
    keyfile::encode_key_file(&keyfile::seal_body(
        &template,
        b,
        &SealKey::from_bytes(SEAL),
    )?)
}

fn advance(file: &[u8]) -> Result<(KeyBody, Vec<u8>), KeyFileError> {
    TokioRuntime::new_multi_thread(1)
        .unwrap()
        .block_on(keyfile::open_and_advance(&OneSeal, CELL, file))
}

/// Every generation of `old`, unchanged and in order, opens `new`.
fn assert_keeps(new: &KeyBody, old: &KeyBody) {
    assert!(new.generations.len() > old.generations.len());
    for (n, o) in new.generations.iter().zip(&old.generations) {
        assert_eq!((n.key_ix, n.dek, &n.key[..]), (o.key_ix, o.dek, &o.key[..]));
    }
}

/// ADR-004 record of lane L4: a file with 4,096 generations, as a cell
/// restarted that often leaves it, opens and draws the next one. The
/// rewritten file opens again at the next start. Every older generation
/// stays as it was, and the newest one seals.
#[test]
fn adr004_a_file_of_4096_generations_opens_advances_and_reopens() {
    let old = body(FULL_BEFORE);
    let (first, file) = advance(&sealed(&old).unwrap()).unwrap();
    assert_keeps(&first, &old);
    assert_eq!(first.generations.len(), FULL_BEFORE + 1);
    assert_eq!(first.generations[FULL_BEFORE].key_ix, 4097);
    let (second, _) = advance(&file).unwrap();
    assert_keeps(&second, &first);
    assert_eq!(second.generations.len(), FULL_BEFORE + 2);
    let keys = second.cell_keys().unwrap();
    assert_eq!(keys.ledger.current().key_ix(), 4098);
}

/// ADR-004 record of lane L4: the file takes its last generation at
/// [`MAX_GENERATIONS`] and refuses the next start, so none is dropped to
/// make room. A longer body does not encode.
#[test]
fn adr004_a_full_key_file_refuses_another_generation() {
    let old = body(MAX_GENERATIONS - 1);
    let (full, file) = advance(&sealed(&old).unwrap()).unwrap();
    assert_keeps(&full, &old);
    assert_eq!(full.generations.len(), MAX_GENERATIONS);
    assert_eq!(advance(&file).unwrap_err(), KeyFileError("generations"));
    assert_eq!(
        sealed(&body(MAX_GENERATIONS + 1)).unwrap_err(),
        KeyFileError("generations")
    );
}

/// ADR-004 record of lane L16: the record of one copy of a full key file
/// fits the copy register, so `copy-key-file` can record it.
#[test]
fn adr004_a_copy_of_a_full_key_file_fits_the_copy_register() {
    let record = CopyRecord::Taken {
        id: CopyId([1; 16]),
        created: 1,
        keys: fstp_cell::key_copy::key_digests(&body(MAX_GENERATIONS)),
    };
    let bytes = copies::encode_record(&record).unwrap();
    assert_eq!(copies::decode_register(&bytes).unwrap(), vec![record]);
}

/// I-81, ADR-004 record of lane L16: `copy-key-file` refuses a copy whose
/// record does not fit the register. The register stays as it was, and
/// neither the copy nor its id file is written.
#[test]
fn i81_a_copy_the_register_has_no_room_for_writes_nothing() {
    let dir = std::env::temp_dir().join(format!("fstp-cell-copy-full-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(keyfile::KEY_FILE),
        sealed(&body(FULL_BEFORE)).unwrap(),
    )
    .unwrap();
    let register = dir.join(fstp_cell::key_copy::COPY_REGISTER);
    let copy = |name: &str| {
        TokioRuntime::new_multi_thread(1)
            .unwrap()
            .block_on(fstp_cell::key_copy::copy_key_file(
                &OneSeal,
                CELL,
                &dir,
                &dir.join(name),
            ))
    };
    for n in 0..7 {
        copy(&format!("copy{n}")).unwrap();
    }
    let before = std::fs::read(&register).unwrap();
    assert!(copy("copy7").is_err(), "the 8th copy passes 1 MiB");
    assert_eq!(std::fs::read(&register).unwrap(), before);
    assert!(!dir.join("copy7").exists() && !dir.join("copy7.id").exists());
    assert_eq!(copies::decode_register(&before).unwrap().len(), 7);
    std::fs::remove_dir_all(&dir).unwrap();
}
