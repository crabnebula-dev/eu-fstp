//! ADR-011 "Two-operator approval", R-SW-02, ADR-012 "Decisions of
//! 2026-12-21" item 8 (decided by Daniel on 2026-12-21, option c): every
//! destructive control-plane job and every open approval is written to
//! the `cp` database, so a restart of `fstp-control` keeps both. Over a
//! real PostgreSQL 16 server, with the `cp` migration set. Written before
//! `fstp_control::jobstore`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use fstp_control::ControlError;
use fstp_control::approval::{
    APPROVAL_LIFETIME_SECS, ApprovalEvent, BookChange, DestructiveJob, JobKind, job_digest,
};
use fstp_control::erase::erasure_jobs;
use fstp_control::jobstore::{apply, load_open, read_jobs, read_log};
use fstp_control::operator::{OperatorLogin, OperatorSession, Purpose, StaffCredential};
use fstp_control::placement::{Cluster, ClusterId, ClusterKind, Placement};
use fstp_cp_proto::{CellId, StaffRef};
use fstp_crypto::sig::Ed25519SigningKey;
use fstp_pgtest::{PgServer, Role};
use fstp_pgwire::{Client, ClientTls, Config, Password};
use fstp_rt::tokio::TokioRuntime;
use fstp_webauthn::{AssertionResponse, CoseKey};

const HOST: &str = "control.example.test";
const T0: i64 = 1_800_000_000;
const APP: ClusterId = ClusterId([0xa0; 16]);
const VAULT: ClusterId = ClusterId([0xb0; 16]);
const CELL: CellId = CellId([0x5c; 16]);

fn rt() -> &'static TokioRuntime {
    static RT: OnceLock<TokioRuntime> = OnceLock::new();
    RT.get_or_init(|| TokioRuntime::new_multi_thread(2).unwrap())
}

/// A software passkey of one staff member.
struct Passkey {
    staff: StaffRef,
    id: Vec<u8>,
    key: Ed25519SigningKey,
    count: u32,
}

impl Passkey {
    fn new(staff: u8, id: u8) -> Passkey {
        Passkey {
            staff: StaffRef([staff; 16]),
            id: vec![id; 16],
            key: Ed25519SigningKey::generate().unwrap(),
            count: 0,
        }
    }

    fn pinned(&self) -> StaffCredential {
        StaffCredential {
            staff: self.staff,
            credential_id: self.id.clone(),
            key: CoseKey::Ed25519 {
                x: self.key.public_key(),
            },
        }
    }

    fn assert(&mut self, challenge: &[u8; 32]) -> AssertionResponse {
        self.count += 1;
        let mut auth = fstp_crypto::sha256(HOST.as_bytes()).to_vec();
        auth.push(0x05);
        auth.extend_from_slice(&self.count.to_be_bytes());
        let b64 = fstp_pgwire::base64::encode(challenge)
            .replace('+', "-")
            .replace('/', "_")
            .replace('=', "");
        let client = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{b64}\",\"origin\":\"https://{HOST}\"}}"
        )
        .into_bytes();
        let mut message = auth.clone();
        message.extend_from_slice(&fstp_crypto::sha256(&client));
        AssertionResponse {
            credential_id: self.id.clone(),
            client_data_json: client,
            authenticator_data: auth,
            signature: self.key.sign(&message).unwrap().to_vec(),
        }
    }
}

fn placement() -> Placement {
    Placement::new(
        &Cluster {
            id: APP,
            kind: ClusterKind::Application,
        },
        &Cluster {
            id: VAULT,
            kind: ClusterKind::Vault,
        },
    )
    .unwrap()
}

/// A migrated `cp` database and a session to it, as its owner.
struct Cp {
    server: PgServer,
    dbname: String,
    client: Client<TokioRuntime>,
}

fn cp_migrations() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("migrations/cp");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();
    files
}

fn cp() -> Cp {
    let server = PgServer::start().unwrap();
    let db = server.fresh_database().unwrap();
    for file in cp_migrations() {
        let sql = std::fs::read_to_string(&file).unwrap();
        server
            .psql(&db.dbname, &sql)
            .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    }
    let tls = ClientTls::new(
        db.server_ca_pem,
        Role::Superuser.client_cert_pem(),
        Role::Superuser.client_key_pem(),
    )
    .unwrap();
    let cfg = Config::new(
        db.host.clone(),
        db.port,
        Role::Superuser.name(),
        Password::new(server.password(Role::Superuser)).unwrap(),
        db.dbname.clone(),
        tls,
    )
    .unwrap()
    .connect_timeout(Some(Duration::from_secs(20)));
    let client = rt().block_on(Client::connect(rt(), &cfg)).unwrap();
    Cp {
        server,
        dbname: db.dbname,
        client,
    }
}

impl Cp {
    fn write(&mut self, login: &mut OperatorLogin) {
        let changes = login.take_book_changes();
        rt().block_on(apply(&mut self.client, &changes)).unwrap();
    }

    fn psql(&self, sql: &str) -> Result<String, String> {
        self.server
            .psql(&self.dbname, sql)
            .map_err(|e| e.to_string())
    }
}

fn session(login: &mut OperatorLogin, p: &mut Passkey, now: i64) -> OperatorSession {
    let c = login.begin(Purpose::Login, now).unwrap();
    login.finish_login(c, &p.assert(&c), now).unwrap().0
}

/// ADR-012 "Decisions of 2026-12-21" item 8, R-SW-02: both operators
/// approve the five jobs of a cell erasure as one batch. `fstp-control`
/// admits `erase-cell` and one agent drop, then restarts. The new process
/// reads the open approvals back and admits the other three drops once
/// each, with the evidence `fstp-pgagent` checks. A job admitted before
/// the restart is not admitted again. `cp.job` holds the five jobs.
#[test]
fn adr011_a_restart_keeps_the_open_approvals_of_an_erasure() {
    let mut cp = cp();
    let mut a = Passkey::new(1, 0xa1);
    let mut b = Passkey::new(2, 0xb2);
    let staff = [a.pinned(), b.pinned()];
    let jobs = erasure_jobs(CELL, &placement()).unwrap();
    let mut login = OperatorLogin::new(HOST, &staff).unwrap();
    let sa = session(&mut login, &mut a, T0);
    let sb = session(&mut login, &mut b, T0);
    for (p, s) in [(&mut a, sa), (&mut b, sb)] {
        let c = login.begin_batch_approval(s, &jobs, T0 + 1).unwrap();
        login.finish_approval(s, c, &p.assert(&c), T0 + 1).unwrap();
    }
    cp.write(&mut login);
    let before: Vec<_> = jobs[..2]
        .iter()
        .map(|j| login.authorise_destructive(sa, j, T0 + 2).unwrap())
        .collect();
    cp.write(&mut login);
    drop(login);

    // The restart: a new login, the open approvals from the database.
    let open = rt().block_on(load_open(&mut cp.client, T0 + 60)).unwrap();
    assert_eq!(open.len(), 2, "one batch approval per operator");
    for o in &open {
        assert_eq!(o.open.len(), 3, "three drops still open: {o:?}");
        assert!(o.evidence.as_ref().is_some_and(|e| e.batch.is_some()));
    }
    let mut login = OperatorLogin::new(HOST, &staff)
        .unwrap()
        .with_open_approvals(open, T0 + 60);
    let sb = session(&mut login, &mut b, T0 + 60);
    assert_eq!(
        login.authorise_destructive(sb, &jobs[0], T0 + 61),
        Err(ControlError::ApprovalRequired),
        "erase-cell ran twice"
    );
    for j in &jobs[2..] {
        let ok = login.authorise_destructive(sb, j, T0 + 61).unwrap();
        assert_eq!(ok.approvers(), [b.staff, a.staff]);
        let ev = ok.evidence().expect("the evidence survived the restart");
        assert_eq!(ev[0], *before[0].evidence().map(|e| &e[1]).unwrap());
    }
    cp.write(&mut login);

    let recorded = rt().block_on(read_jobs(&mut cp.client)).unwrap();
    // Rows of one second have no order among themselves.
    let mut got: Vec<_> = recorded.iter().map(|r| r.digest).collect();
    let mut want: Vec<_> = jobs.iter().map(job_digest).collect();
    got.sort();
    want.sort();
    assert_eq!(got, want);
    for r in &recorded {
        if r.digest == job_digest(&jobs[0]) {
            assert_eq!(
                (r.kind, r.cell, r.cluster),
                (JobKind::EraseCell, Some(CELL), None)
            );
        } else {
            assert_eq!(r.kind, JobKind::Pgagent);
            assert!(r.cluster == Some(APP) || r.cluster == Some(VAULT), "{r:?}");
            assert_eq!(r.cell, None);
        }
    }
    assert!(
        rt().block_on(load_open(&mut cp.client, T0 + 62))
            .unwrap()
            .is_empty(),
        "an approval that admitted every job of its batch stays open"
    );
    let log = rt().block_on(read_log(&mut cp.client, 100)).unwrap();
    let ran = log
        .iter()
        .filter(|e| matches!(e, ApprovalEvent::Ran { .. }))
        .count();
    let refused = log
        .iter()
        .filter(|e| matches!(e, ApprovalEvent::Refused { .. }))
        .count();
    assert_eq!((ran, refused), (5, 1), "{log:?}");
}

/// ADR-012 "Decisions of 2026-12-21" item 8: a `declare-restore` job
/// approved by two operators, one of them before a restart, is admitted
/// after it and recorded with its cell. Approvals older than the
/// approval lifetime are deleted at the restart and admit nothing.
#[test]
fn adr011_a_restart_keeps_a_declare_restore_approval_only_while_fresh() {
    let mut cp = cp();
    let mut a = Passkey::new(1, 0xa1);
    let mut b = Passkey::new(2, 0xb2);
    let staff = [a.pinned(), b.pinned()];
    let job = DestructiveJob::DeclareRestore {
        cell: CELL,
        chain: fstp_audit::ChainId::App,
        head: (41, [7; 32]),
        job: [9; 16],
    };
    let mut login = OperatorLogin::new(HOST, &staff).unwrap();
    let sa = session(&mut login, &mut a, T0);
    let c = login.begin_approval(sa, &job, T0).unwrap();
    login.finish_approval(sa, c, &a.assert(&c), T0).unwrap();
    cp.write(&mut login);

    // A restart too late: the approval is gone.
    let late = T0 + APPROVAL_LIFETIME_SECS + 1;
    assert!(
        rt().block_on(load_open(&mut cp.client, late))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        cp.psql("SELECT count(*) FROM cp.job_approval")
            .unwrap()
            .trim(),
        "0"
    );

    // Approved again, then a restart in time.
    let t1 = late + 10;
    let sa = session(&mut login, &mut a, t1);
    let c = login.begin_approval(sa, &job, t1).unwrap();
    login.finish_approval(sa, c, &a.assert(&c), t1).unwrap();
    cp.write(&mut login);
    let open = rt().block_on(load_open(&mut cp.client, t1 + 30)).unwrap();
    let mut login = OperatorLogin::new(HOST, &staff)
        .unwrap()
        .with_open_approvals(open, t1 + 30);
    let sb = session(&mut login, &mut b, t1 + 30);
    let c = login.begin_approval(sb, &job, t1 + 30).unwrap();
    login
        .finish_approval(sb, c, &b.assert(&c), t1 + 30)
        .unwrap();
    let ok = login.authorise_destructive(sb, &job, t1 + 31).unwrap();
    assert_eq!(ok.approvers(), [b.staff, a.staff]);
    cp.write(&mut login);
    let recorded = rt().block_on(read_jobs(&mut cp.client)).unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].kind, JobKind::DeclareRestore);
    assert_eq!(recorded[0].cell, Some(CELL));
    assert_eq!(recorded[0].cluster, None);
}

/// ADR-011 "Log": the approval log in `cp.job_event` refuses UPDATE,
/// DELETE and TRUNCATE for every role, the owner included. A change that
/// a column check refuses writes nothing of its batch.
#[test]
fn adr011_the_job_log_is_append_only_and_a_refused_batch_writes_nothing() {
    let mut cp = cp();
    let event = ApprovalEvent::Approved {
        digest: fstp_control::approval::JobDigest([1; 32]),
        staff: StaffRef([1; 16]),
        at: T0,
    };
    rt().block_on(apply(&mut cp.client, &[BookChange::Logged(event)]))
        .unwrap();
    for sql in [
        "UPDATE cp.job_event SET at = 0",
        "DELETE FROM cp.job_event",
        "TRUNCATE cp.job_event",
    ] {
        assert!(cp.psql(sql).is_err(), "{sql} was not refused");
    }
    assert_eq!(
        cp.psql("SELECT count(*) FROM cp.job_event").unwrap().trim(),
        "1"
    );

    // A job record whose two approvers are one person: the check refuses
    // it, and the event before it in the batch is rolled back.
    let same = StaffRef([3; 16]);
    let bad = fstp_control::approval::JobRecord {
        id: [4; 16],
        digest: fstp_control::approval::JobDigest([2; 32]),
        kind: JobKind::EraseCell,
        cluster: None,
        cell: Some(CELL),
        approvers: [same, same],
        at: T0,
    };
    let changes = [
        BookChange::Logged(ApprovalEvent::Refused {
            digest: bad.digest,
            requester: same,
            at: T0,
        }),
        BookChange::Admitted(bad),
    ];
    assert!(rt().block_on(apply(&mut cp.client, &changes)).is_err());
    assert_eq!(
        cp.psql("SELECT count(*) FROM cp.job_event").unwrap().trim(),
        "1"
    );
    assert_eq!(cp.psql("SELECT count(*) FROM cp.job").unwrap().trim(), "0");
}

/// A restart at `now` from the rows of `cp`.
fn restart(cp: &mut Cp, staff: &[StaffCredential], now: i64) -> OperatorLogin {
    let open = rt().block_on(load_open(&mut cp.client, now)).unwrap();
    OperatorLogin::new(HOST, staff)
        .unwrap()
        .with_open_approvals(open, now)
}

/// `p` approves `job` at `now` and stores it.
fn approve(
    cp: &mut Cp,
    login: &mut OperatorLogin,
    p: &mut Passkey,
    job: &DestructiveJob,
    now: i64,
) {
    let s = session(login, p, now);
    let c = login.begin_approval(s, job, now).unwrap();
    login.finish_approval(s, c, &p.assert(&c), now).unwrap();
    cp.write(login);
}

/// After a restart at `now`, `p` approves `job` and asks to run it.
fn own_and_take(
    cp: &mut Cp,
    staff: &[StaffCredential],
    p: &mut Passkey,
    job: &DestructiveJob,
    now: i64,
) -> Result<(), ControlError> {
    let mut login = restart(cp, staff, now);
    let s = session(&mut login, p, now);
    let c = login.begin_approval(s, job, now).unwrap();
    login.finish_approval(s, c, &p.assert(&c), now).unwrap();
    login.authorise_destructive(s, job, now + 1).map(|_| ())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// ADR-005 rule "no isolation invariant rests on a `cp` row alone",
/// R-SW-02, ADR-012 "Decisions of 2026-12-21" item 8: the managed
/// provider can write `cp` rows. At a restart, an approval row counts
/// only when its passkey assertion verifies again against the pinned
/// passkey of the staff member it names, over the challenge of its job.
/// A row moved to another staff member, a row without evidence and a
/// row whose time was moved past its challenge admit nothing. The same
/// approval left as signed counts.
#[test]
fn adr011_a_restart_drops_approval_rows_the_staff_did_not_sign() {
    let mut cp = cp();
    let mut a = Passkey::new(1, 0xa1);
    let mut b = Passkey::new(2, 0xb2);
    let staff = [a.pinned(), b.pinned()];
    let job = DestructiveJob::EraseCell { cell: CELL };
    let b_staff = format!("\\x{}", hex(&b.staff.0));

    // A's approval, moved to B.
    let mut login = OperatorLogin::new(HOST, &staff).unwrap();
    approve(&mut cp, &mut login, &mut a, &job, T0);
    cp.psql(&format!("UPDATE cp.job_approval SET staff = '{b_staff}'"))
        .unwrap();
    assert_eq!(
        own_and_take(&mut cp, &staff, &mut a, &job, T0 + 10),
        Err(ControlError::ApprovalRequired),
        "a row moved to another staff member counted"
    );

    // A row of B without evidence.
    cp.psql("DELETE FROM cp.job_approval").unwrap();
    let id = "00000000-0000-4000-8000-000000000001";
    cp.psql(&format!(
        "INSERT INTO cp.job_approval (id, staff, at, batch) VALUES ('{id}', '{b_staff}', {}, false); \
         INSERT INTO cp.job_approval_digest VALUES ('{id}', 0, '\\x{}', true);",
        T0 + 20,
        hex(&job_digest(&job).0)
    ))
    .unwrap();
    assert_eq!(
        own_and_take(&mut cp, &staff, &mut a, &job, T0 + 21),
        Err(ControlError::ApprovalRequired),
        "a row without evidence counted"
    );

    // B's own approval, its time moved past its challenge's lifetime.
    cp.psql("DELETE FROM cp.job_approval").unwrap();
    let mut login = restart(&mut cp, &staff, T0 + 30);
    approve(&mut cp, &mut login, &mut b, &job, T0 + 30);
    let later = T0 + 30 + fstp_control::operator::CHALLENGE_LIFETIME_SECS + 60;
    cp.psql(&format!("UPDATE cp.job_approval SET at = {later}"))
        .unwrap();
    assert_eq!(
        own_and_take(&mut cp, &staff, &mut a, &job, later + 1),
        Err(ControlError::ApprovalRequired),
        "a row with a moved time counted"
    );

    // B's approval left as signed counts after a restart.
    cp.psql("DELETE FROM cp.job_approval").unwrap();
    let mut login = restart(&mut cp, &staff, later + 2);
    approve(&mut cp, &mut login, &mut b, &job, later + 2);
    assert_eq!(
        own_and_take(&mut cp, &staff, &mut a, &job, later + 3),
        Ok(())
    );
}
