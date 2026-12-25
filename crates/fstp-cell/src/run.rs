//! The `fstp-cell` binary's commands over a configuration file (ADR-026
//! "Configuration", lane L4, gaps G1, G8, G10 and G11).
//!
//! - [`serve`] starts the cell named by the file and serves it until
//!   SIGTERM or SIGINT drains it.
//! - [`first_admin`] starts the same cell with every listener on a loopback
//!   port the system picks, records the first admin's invitation, writes
//!   its token once to a new file, and stops (D4). With `--email` it also
//!   records the first admin's login email (ADR-026 "First admin email").
//! - [`provision_tenant`] starts the cell the same way, records
//!   `TenantProvisioned`, and stops (ADR-026 "Tenant provisioning").
//! - [`init_keys`] creates the sealed cell key file at genesis, through the
//!   dedicated custody entry, and writes the public keys the witness and
//!   the vault pin (ADR-004 record of L4).
//!
//! Every start reads the credentials directory by fixed name, opens the
//! cell key file, draws a new ledger key generation and rewrites the file
//! before any seal ([`crate::keyfile`]). One tokio runtime runs the cell,
//! through `fstp-rt` (ADR-002).

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fstp_rt::Runtime;
use fstp_rt::tokio::TokioRuntime;

use crate::CellError;
use crate::config::{self, ConfigError, FileConfig, ServerKind};
use crate::engine::startup::ClusterRole;
use crate::keyfile;
use crate::process::{self, CellProcessParts, Listen, RegisteredSpki, StartOptions};

/// The environment variable that names the configuration file.
pub const CONFIG_ENV: &str = "FSTP_CELL_CONFIG";

/// How long the cell drains at SIGTERM.
pub const DRAIN: Duration = Duration::from_secs(20);

/// The worker threads of the runtime.
const WORKERS: usize = 4;

/// How long a database connection may take to open.
const DB_CONNECT: Duration = Duration::from_secs(20);

fn cfg_err(rule: &'static str) -> CellError {
    CellError::Config(ConfigError::Invalid(rule))
}

/// Reads the credential `name` of the credentials directory. The error
/// names the file, never its bytes.
fn read(dir: &Path, name: &'static str) -> Result<Vec<u8>, CellError> {
    std::fs::read(dir.join(name)).map_err(|_| cfg_err(name))
}

/// The pinned restore declaration keys of a control plane, from the
/// credentials file `restore-declaration-keys`, in the form of
/// `witness-receipt-keys` (ADR-012 record of lane m10/saas-declare). A
/// cell that takes `control_plane` declarations fails closed without a
/// decodable file of composite keys. A `witness_key` cell, such as the
/// pilot, reads none and pins none.
///
/// # Errors
///
/// [`CellError::Config`] naming the file.
pub(crate) fn read_declaration_keys(
    dir: &Path,
    declarations: config::RestoreDeclarations,
) -> Result<Vec<Vec<u8>>, CellError> {
    const FILE: &str = crate::engine::startup::DECLARATION_KEYS_FILE;
    if declarations != config::RestoreDeclarations::ControlPlane {
        return Ok(Vec::new());
    }
    let keys = config::decode_receipt_keys(&read(dir, FILE)?).map_err(|_| cfg_err(FILE))?;
    crate::engine::startup::check_declaration_pin(declarations, true, &keys)
        .map_err(|_| cfg_err(FILE))?;
    Ok(keys)
}

/// Reads a one-line secret, without its line end.
fn read_secret(dir: &Path, name: &'static str) -> Result<String, CellError> {
    let bytes = read(dir, name)?;
    let text = String::from_utf8(bytes).map_err(|_| cfg_err(name))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// The configuration file named by [`CONFIG_ENV`], decoded.
///
/// # Errors
///
/// [`CellError::Config`] for a missing or refused file.
pub fn load_config() -> Result<FileConfig, CellError> {
    let path = std::env::var_os(CONFIG_ENV).ok_or(CellError::Config(ConfigError::Missing))?;
    let bytes = crate::read_config(Path::new(&path))?;
    config::decode_file(&bytes).map_err(CellError::Config)
}

/// One vault client shared by the engine and the API core.
#[derive(Clone)]
pub struct SharedVault<R: Runtime>(Arc<crate::vault::HttpVaultClient<R>>);

impl<R: Runtime> crate::engine::VaultClient for SharedVault<R> {
    fn epoch(
        &self,
    ) -> impl std::future::Future<
        Output = Result<fstp_domain::id::VaultEpoch, fstp_cell_core::driver::VaultFault>,
    > + Send {
        let v = Arc::clone(&self.0);
        async move { v.epoch().await }
    }

    fn ask(
        &self,
        queries: &[fstp_domain::oracle::Query],
        reaction_for: Option<fstp_domain::id::VaultEpoch>,
        at: fstp_domain::time::Timestamp,
    ) -> impl std::future::Future<
        Output = Result<fstp_domain::oracle::Answers, fstp_cell_core::driver::VaultFault>,
    > + Send {
        self.0.ask(queries, reaction_for, at)
    }

    fn ack(
        &self,
        epoch: fstp_domain::id::VaultEpoch,
        seq: fstp_ledger::Seq,
        link: [u8; 32],
    ) -> impl std::future::Future<Output = Result<(), fstp_cell_core::driver::VaultFault>> + Send
    {
        self.0.ack(epoch, seq, link)
    }

    fn mask(
        &self,
        team: &[fstp_domain::id::AccountId],
        texts: &[String],
    ) -> impl std::future::Future<
        Output = Result<Vec<Vec<fstp_vault_proto::WireSpan>>, fstp_cell_core::driver::VaultFault>,
    > + Send {
        self.0.mask_texts(team, texts)
    }
}

/// The login of `role` on the cell database, with its client certificate,
/// key and password from the credentials directory (ADR-026 "Logins").
fn login(cfg: &FileConfig, role: fstp_pgstore::Role) -> Result<fstp_pgwire::Config, CellError> {
    let dir = &cfg.credentials_dir;
    let (pem, key, password): (&'static str, &'static str, &'static str) = match role {
        fstp_pgstore::Role::Writer => ("writer.pem", "writer.key", "writer.password"),
        fstp_pgstore::Role::App => ("app.pem", "app.key", "app.password"),
        fstp_pgstore::Role::Keys => ("keys.pem", "keys.key", "keys.password"),
        _ => return Err(cfg_err("database role")),
    };
    let tls =
        fstp_pgwire::ClientTls::new(&read(dir, "db-ca.pem")?, &read(dir, pem)?, &read(dir, key)?)
            .map_err(|_| cfg_err(pem))?;
    let password =
        fstp_pgwire::Password::new(read_secret(dir, password)?).map_err(|_| cfg_err(password))?;
    let user = format!("{}_{}", cfg.database.dbname, role.suffix());
    Ok(fstp_pgwire::Config::new(
        cfg.database.host.clone(),
        cfg.database.port,
        user.as_str(),
        password,
        cfg.database.dbname.clone(),
        tls,
    )
    .map_err(|_| cfg_err("database"))?
    .connect_timeout(Some(DB_CONNECT)))
}

/// The parts and options of the cell of `cfg` on `rt`, with `keys` from
/// the opened key file and the listeners at `listen`.
fn parts(
    rt: &TokioRuntime,
    cfg: &FileConfig,
    keys: process::CellKeys,
    listen: Listen,
) -> Result<
    (
        CellProcessParts<SharedCustody, SharedVault<TokioRuntime>>,
        StartOptions,
    ),
    CellError,
> {
    let dir = &cfg.credentials_dir;
    let tls_err = |name: &'static str| move |_| cfg_err(name);
    let custody = SharedCustody(Arc::new(
        fstp_custody::KeydCustody::new(&cfg.keyd_socket).map_err(|_| cfg_err("keyd_socket"))?,
    ));
    let witness = crate::witness::link::WitnessEndpoint {
        addr: cfg.witness.address,
        server_name: cfg.witness.server_name.clone(),
        tls: fstp_tls::ClientConfig::mutual(
            &read(dir, "witness-ca.pem")?,
            &read(dir, "witness.pem")?,
            &read(dir, "witness.key")?,
        )
        .map_err(tls_err("witness.pem"))?,
        ca_digest: cfg.witness.ca_spki_sha256,
    };
    let witness_keys = config::decode_receipt_keys(&read(dir, "witness-receipt-keys")?)
        .map_err(CellError::Config)?;
    let declaration_keys = read_declaration_keys(dir, cfg.core.restore_declarations)?;
    let vault = SharedVault(Arc::new(crate::vault::HttpVaultClient::new(
        rt.clone(),
        format!("https://{}", cfg.vault.address),
        fstp_tls::ClientConfig::mutual(
            &read(dir, "vault-ca.pem")?,
            &read(dir, "vault.pem")?,
            &read(dir, "vault.key")?,
        )
        .map_err(tls_err("vault.pem"))?,
    )));
    let tunnel_tls = crate::http::tunnel::TunnelTls {
        tunnel: Arc::new(
            fstp_tls::ServerConfig::mutual(
                &read(dir, "tunnel.pem")?,
                &read(dir, "tunnel.key")?,
                &read(dir, "tunnel-ca.pem")?,
            )
            .map_err(tls_err("tunnel.pem"))?,
        ),
        origin: Arc::new(
            fstp_tls::ServerConfig::new(&read(dir, "origin.pem")?, &read(dir, "origin.key")?)
                .map_err(tls_err("origin.pem"))?,
        ),
    };
    let internal_tls = Arc::new(
        fstp_tls::ServerConfig::mutual(
            &read(dir, "internal.pem")?,
            &read(dir, "internal.key")?,
            &read(dir, "cell-ca.pem")?,
        )
        .map_err(tls_err("internal.pem"))?,
    );
    let (pages, web_assets) = match &cfg.assets_dir {
        Some(assets) => {
            let auth = assets.join("auth");
            let pages = crate::http::pages::Pages::load(&auth, &auth)
                .map_err(|_| cfg_err("assets_dir/auth"))?;
            let app = process::load_web_assets(&assets.join("app"))
                .map_err(|_| cfg_err("assets_dir/app"))?;
            (Some(pages), app)
        }
        None => (
            None,
            process::stub_web_assets().map_err(|_| cfg_err("assets_dir"))?,
        ),
    };
    let registered_servers = cfg
        .registered_servers
        .iter()
        .map(|r| RegisteredSpki {
            digest: r.spki_sha256,
            role: match r.kind {
                ServerKind::Application => ClusterRole::Application,
                ServerKind::Vault => ClusterRole::Vault,
                ServerKind::Control | ServerKind::Witness => ClusterRole::Other,
            },
        })
        .collect();
    // D3: one platform relay for proof mail and for the API core's
    // delivered mail (role invitations, recovery approvals, lane L5).
    let mail_ca = match std::fs::read(dir.join("mail-ca.pem")) {
        Ok(pem) => Some(pem),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(cfg_err("mail-ca.pem")),
    };
    let relay: Option<Arc<crate::mail::SmtpRelay<TokioRuntime>>> = match &cfg.mail {
        None => None,
        Some(m) => {
            let password = read_secret(dir, "mail.password")?;
            let credentials = fstp_smtp::client::Credentials::try_new(&m.username, &password)
                .map_err(|_| cfg_err("mail.password"))?;
            Some(Arc::new(
                crate::mail::SmtpRelay::new(
                    cfg.core.mode,
                    rt.clone(),
                    crate::mail::RelayParts {
                        relay: &m.relay,
                        address: m.address,
                        sender: &m.sender,
                        helo: &cfg.host,
                        credentials,
                        ca_pem: mail_ca.as_deref(),
                    },
                )
                .map_err(|_| cfg_err("mail"))?,
            ))
        }
    };
    let proof_mail: Arc<dyn crate::mail::ProofMail> = match &relay {
        None => Arc::new(crate::mail::NoProofMail),
        Some(r) => Arc::new(crate::mail::RelayProofMail::new(
            rt.clone(),
            Arc::clone(r) as Arc<dyn crate::mail::MailRelay>,
            &cfg.host,
        )),
    };
    let api_relay = relay.map(|r| r as process::ApiRelay);
    // ADR-027: the creator shell over the configured probes. The relay
    // probe checks the relay the cell submits to.
    let shell = cfg.shell.clone().unwrap_or_default();
    // ADR-026 record of lane L18: the same probes serve onboarding's
    // Domains and email and Channels steps through the API core.
    let (creator_shell, tenant_prober) = crate::shell::facts::production_probes(
        rt.clone(),
        crate::shell::facts::ShellSettings {
            resolver: shell.resolver,
            probes: crate::shell::probe::ProbeSettings {
                mail_relay: cfg.mail.as_ref().map(|m| m.relay.clone()),
                mail_address: cfg.mail.as_ref().and_then(|m| m.address),
                mail_ca_pem: mail_ca,
                sending_domain: shell.sending_domain,
                dkim_selector: shell.dkim_selector,
            },
            platform_url: shell.platform_url,
        },
    );
    let parts = CellProcessParts {
        cell: cfg.core.cell.0,
        mode: cfg.core.mode,
        host: cfg.host.clone(),
        writer: login(cfg, fstp_pgstore::Role::Writer)?,
        app: login(cfg, fstp_pgstore::Role::App)?,
        registered_servers,
        custody,
        keystore: login(cfg, fstp_pgstore::Role::Keys)?,
        keys,
        witness,
        witness_keys,
        vault,
        tunnel_tls,
        internal_tls,
        pages,
        listen,
    };
    // ADR-026 section of lane `m10/checks-runner`: the payment checks
    // runner always runs, over the forge allowlist of `checks`. An empty
    // list refuses every fetch, so the checks fail closed (I-32).
    let forge_hosts = cfg
        .checks
        .as_ref()
        .map(|c| c.forge_hosts.clone())
        .unwrap_or_default();
    let forge = crate::egress::SharedForge::new(crate::egress::ForgeClient::new(
        crate::egress::ForgePolicy::new(forge_hosts),
        rt.clone(),
        crate::egress::TlsForgeTransport::new(rt.clone()).map_err(|_| cfg_err("checks"))?,
    ));
    let options = StartOptions {
        proof_mail,
        api_relay,
        creator_shell,
        // ADR-021, ADR-026 record of lane L18: the organisation port keeps
        // its default, "not active". Only the ledger activates.
        tenant_prober: Some(tenant_prober),
        web_assets: Some(web_assets),
        // ADR-028 record of lane L20: the System page's host status file.
        host_status: cfg.host_status.clone(),
        checks: Some(forge),
        declaration_keys,
        ..StartOptions::default()
    };
    Ok((parts, options))
}

/// Opens the cell key file through its dedicated custody entry, draws a
/// new ledger key generation and rewrites the file before any seal
/// (ADR-004 record of L4). The keys of the start.
async fn open_keys(cfg: &FileConfig) -> Result<process::CellKeys, CellError> {
    let path = cfg.credentials_dir.join(keyfile::KEY_FILE);
    let bytes = std::fs::read(&path).map_err(|_| cfg_err(keyfile::KEY_FILE))?;
    let custody = fstp_custody::KeydCustody::new(&cfg.key_file_keyd_socket)
        .map_err(|_| cfg_err("key_file_keyd_socket"))?;
    let (body, file) = keyfile::open_and_advance(&custody, cfg.core.cell.0, &bytes)
        .await
        .map_err(|e| CellError::Keys(e.0))?;
    keyfile::write_atomic(&path, &file).map_err(|e| CellError::Keys(e.0))?;
    crate::key_copy::report(&cfg.credentials_dir, &body);
    body.cell_keys().map_err(|e| CellError::Keys(e.0))
}

fn runtime() -> Result<TokioRuntime, CellError> {
    TokioRuntime::new_multi_thread(WORKERS).map_err(|e| CellError::Io(e.kind()))
}

fn listen_of(cfg: &FileConfig) -> Listen {
    Listen {
        tunnel: cfg.listen.tunnel,
        internal: cfg.listen.internal,
        health: cfg.listen.health,
    }
}

/// The App chain's keystore snapshot writer of `cfg`, or `None` when the
/// file names no object store (ADR-012 record of lane L17, row
/// "Fallback"). The snapshot key file `cell-snapshot.key` is created
/// through the cell's own `fstp-keyd` entry when it is missing (ADR-004
/// record of lane L17, row "Genesis"), and a version 1 file is upgraded
/// through it (ADR-012 record of lane m10/backup-followups, row
/// "Upgrade"), so no operator step is needed. Each store's credentials
/// come from the credentials directory by fixed name, as for
/// `fstp-backup`, and every store gets each snapshot.
///
/// # Errors
///
/// [`CellError::Config`] for a credential or key file that does not read,
/// write or decode, and [`CellError::Keys`] when custody refuses the
/// create or the upgrade.
pub async fn keystore_snapshots(
    rt: &TokioRuntime,
    cfg: &FileConfig,
) -> Result<Option<fstp_backup::Snapshots>, CellError> {
    use fstp_backup::BackupError;
    use fstp_backup::snapshot::{self, SnapshotOwner};
    let Some(first) = cfg.object_store.clone() else {
        return Ok(None);
    };
    let dir = &cfg.credentials_dir;
    let endpoints: Vec<_> = std::iter::once(first)
        .chain(cfg.more_stores.iter().cloned())
        .collect();
    let stores =
        snapshot::s3_stores(rt, dir, &endpoints).map_err(|_| cfg_err("s3-access-key-id"))?;
    let owner = SnapshotOwner::App;
    let name = fstp_backup::keyfile::CELL_SNAPSHOT_KEY_FILE;
    let custody =
        fstp_custody::KeydCustody::new(&cfg.keyd_socket).map_err(|_| cfg_err("keyd_socket"))?;
    let key = snapshot::load_key(&custody, &dir.join(name), cfg.core.cell.0, owner)
        .await
        .map_err(|e| match e {
            BackupError::Custody(_) | BackupError::Seal(_) => {
                CellError::Keys("the cell snapshot key")
            }
            _ => cfg_err(name),
        })?;
    fstp_backup::Snapshots::with_stores(stores, key)
        .map(Some)
        .map_err(|_| cfg_err("object_stores"))
}

/// The registered cluster server keys of `cfg`, as the start checks them.
fn registered_of(cfg: &FileConfig) -> Vec<RegisteredSpki> {
    cfg.registered_servers
        .iter()
        .map(|r| RegisteredSpki {
            digest: r.spki_sha256,
            role: match r.kind {
                ServerKind::Application => ClusterRole::Application,
                ServerKind::Vault => ClusterRole::Vault,
                ServerKind::Control | ServerKind::Witness => ClusterRole::Other,
            },
        })
        .collect()
}

/// `fstp-cell restore-keystore [<snapshot id>]` (ADR-012 record of lane
/// L27, row "App restore"), with the cell stopped, after a restore of the
/// application cluster. It reads the restored keystore tables over the
/// keys role, fetches the named snapshot or the newest one, keeps the
/// newest copy that opens through the cell's custody entry
/// (`crate::tasks::erasure::restore::choose`), and writes it whole in one
/// transaction. It prints nothing.
///
/// # Errors
///
/// [`CellError::Config`] for a refused configuration or credential, and
/// [`CellError::Keys`] when no copy opens or a step fails.
pub fn restore_keystore(cfg: &FileConfig, id: Option<[u8; 16]>) -> Result<(), CellError> {
    use crate::tasks::erasure::{restore, rows_image};
    let rt = runtime()?;
    let task_rt = rt.clone();
    rt.block_on(async move {
        let cell = cfg.core.cell.0;
        let custody =
            fstp_custody::KeydCustody::new(&cfg.keyd_socket).map_err(|_| cfg_err("keyd_socket"))?;
        let keys = login(cfg, fstp_pgstore::Role::Keys)?
            .server_check(process::application_server_check(&registered_of(cfg)));
        let pool =
            fstp_pgstore::Pool::open(task_rt.clone(), cell, fstp_pgstore::Role::Keys, keys, 1)
                .await
                .map_err(|_| CellError::Keys("the keys role of the cell database"))?;
        let tables = fstp_pgstore::KeystoreTables::new(pool)
            .map_err(|_| CellError::Keys("the keystore tables"))?;
        let backup = tables
            .load()
            .await
            .map_err(|_| CellError::Keys("the keystore tables"))?;
        let backup = backup.chain.is_some().then_some(backup);
        let snapshots = keystore_snapshots(&task_rt, cfg).await?;
        let snapshot = match &snapshots {
            None => None,
            Some(s) => {
                let id = match id {
                    Some(id) => Some(id),
                    None => s
                        .latest()
                        .await
                        .map_err(|_| CellError::Keys("the snapshot pointer"))?,
                };
                match id {
                    None => None,
                    Some(id) => {
                        let bytes = s
                            .fetch(&custody, id)
                            .await
                            .map_err(|_| CellError::Keys("the keystore snapshot"))?;
                        let (c, rows) = rows_image::decode(&bytes)
                            .map_err(|_| CellError::Keys("the keystore snapshot"))?;
                        if c != cell {
                            return Err(CellError::Keys("the snapshot cell"));
                        }
                        Some(rows)
                    }
                }
            }
        };
        let (_, changes) =
            restore::choose(&custody, cell, backup.as_ref(), snapshot.as_ref()).await?;
        if let Some(c) = changes {
            tables
                .apply(&c)
                .await
                .map_err(|_| CellError::Keys("the keystore tables refused the restore"))?;
        }
        Ok(())
    })
}

/// `fstp-cell check-keystore <port>` (ADR-012 record of lane
/// m10/backup-health, row "Check: keystore"): the restore drill's check
/// of a scratch cluster at `port` on the configured database host. It
/// reads the restored keystore tables over the keys role and opens them
/// through the cell's custody entry with the check of `restore-keystore`
/// (`crate::tasks::erasure::restore::check_rows`). It writes nothing,
/// takes no lock, fetches no snapshot, reaches no witness and prints
/// nothing.
///
/// # Errors
///
/// [`CellError::Config`] for a refused configuration or credential, and
/// [`CellError::Keys`] or [`CellError::Custody`] when the rows do not
/// open.
pub fn check_keystore(cfg: &FileConfig, port: u16) -> Result<(), CellError> {
    use crate::tasks::erasure::restore;
    let rt = runtime()?;
    let task_rt = rt.clone();
    rt.block_on(async move {
        let cell = cfg.core.cell.0;
        let custody =
            fstp_custody::KeydCustody::new(&cfg.keyd_socket).map_err(|_| cfg_err("keyd_socket"))?;
        let mut scratch = cfg.clone();
        scratch.database.port = port;
        let keys = login(&scratch, fstp_pgstore::Role::Keys)?
            .server_check(process::application_server_check(&registered_of(cfg)));
        let pool =
            fstp_pgstore::Pool::open(task_rt.clone(), cell, fstp_pgstore::Role::Keys, keys, 1)
                .await
                .map_err(|_| CellError::Keys("the keys role of the scratch database"))?;
        let tables = fstp_pgstore::KeystoreTables::new(pool)
            .map_err(|_| CellError::Keys("the keystore tables"))?;
        let rows = tables
            .load()
            .await
            .map_err(|_| CellError::Keys("the keystore tables"))?;
        if rows.chain.is_none() {
            return Err(CellError::Keys("no keystore chain row"));
        }
        restore::check_rows(&custody, cell, rows).await
    })
}

/// `fstp-cell check-chain <port> <copy dir> <out>` (ADR-012 record of lane
/// m10/drill-chain, row "Check-only commands"): the restore drill's check
/// of the App chain of a scratch cluster at `port` against the witness
/// copy that `fstp-backup witness-fetch` wrote to `copy`. It reads the
/// chain over the writer login with the start-up reader, loads the copy
/// with the witness file store reader, and runs
/// `fstp_audit::verify::verify_restored` under the pinned witness receipt
/// keys. It opens no key, writes no row, reaches no witness and serves
/// nothing. On success it writes one check line
/// ([`fstp_obs::drill_status::ChainCheck`]) to the new file `out`, mode
/// 0600, since standard output belongs to the metric writer (R-NF-02).
///
/// # Errors
///
/// [`CellError::Config`] for a refused configuration or credential,
/// [`CellError::Store`] when the scratch database does not answer, and
/// [`CellError::ChainTamper`] for a copy that does not load or a chain
/// that does not verify against it.
pub fn check_chain(cfg: &FileConfig, port: u16, copy: &Path, out: &Path) -> Result<(), CellError> {
    use fstp_audit::{CellId, ChainId};
    use fstp_witness::drill::{Restored, check_restored, load_copy};
    let cell = cfg.core.cell.0;
    let witness_keys =
        config::decode_receipt_keys(&read(&cfg.credentials_dir, "witness-receipt-keys")?)
            .map_err(CellError::Config)?;
    let copied = load_copy(copy, CellId(cell), ChainId::App).map_err(|_| CellError::ChainTamper)?;
    let rt = runtime()?;
    let task_rt = rt.clone();
    let line = rt.block_on(async move {
        let mut scratch = cfg.clone();
        scratch.database.port = port;
        let writer = login(&scratch, fstp_pgstore::Role::Writer)?
            .server_check(process::application_server_check(&registered_of(cfg)));
        let pool = fstp_pgstore::Pool::open(task_rt, cell, fstp_pgstore::Role::Writer, writer, 1)
            .await
            .map_err(|_| CellError::Store(fstp_ledger::StoreError::Unavailable))?;
        let chain = fstp_pgstore::read_chain_rows_of(&pool)
            .await
            .map_err(|_| CellError::Store(fstp_ledger::StoreError::Unavailable))?;
        let restored = Restored {
            cell: CellId(cell),
            chain: ChainId::App,
            rows: &chain.rows,
            ledger: &chain.stored,
            anchors: &chain.anchors,
        };
        check_restored(&restored, &copied, &witness_keys).map_err(|_| CellError::ChainTamper)
    })?;
    write_new(
        out,
        fstp_obs::drill_status::encode_chain_check(&line).as_bytes(),
    )
}

/// Serves the cell of `cfg` until SIGTERM or SIGINT drains it (module
/// documentation).
///
/// # Errors
///
/// The first step that fails, as a [`CellError`].
pub fn serve(cfg: &FileConfig) -> Result<(), CellError> {
    use fstp_rt::signal::{Signals as _, TerminationListener as _};
    let rt = runtime()?;
    // Registered before the start, so a SIGTERM during it is queued.
    let mut term = rt.listen_termination().map_err(|_| CellError::Signal)?;
    let task_rt = rt.clone();
    rt.block_on(async move {
        let keys = open_keys(cfg).await?;
        let (parts, mut options) = parts(&task_rt, cfg, keys, listen_of(cfg))?;
        options.keystore_snapshots = keystore_snapshots(&task_rt, cfg)
            .await?
            .map(|s| (s, cfg.credentials_dir.clone()));
        let running = process::start_with(&task_rt, parts, options).await?;
        let _ = fstp_obs::log_to_stderr(&fstp_obs::LogEvent::Started);
        let _ = term.recv().await;
        let _ = fstp_obs::log_to_stderr(&fstp_obs::LogEvent::ShuttingDown);
        running.shutdown(DRAIN).await
    })
}

/// The first admin's token in the form `fstp-cell first-admin` writes:
/// one lowercase hex line per half.
#[must_use]
pub fn token_text(token: &process::FirstAdminToken) -> zeroize::Zeroizing<String> {
    let mut out = zeroize::Zeroizing::new(String::with_capacity(130));
    for half in std::iter::once(&token.first).chain(token.second.iter()) {
        for b in half {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out.push('\n');
    }
    out
}

/// Writes `text` to a new file `path` with mode 0600. An existing file is
/// refused, so a token is written once.
fn write_new(path: &Path, text: &[u8]) -> Result<(), CellError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| cfg_err("output file"))?;
    f.write_all(text)
        .and_then(|()| f.sync_all())
        .map_err(|_| cfg_err("output file"))
}

/// Starts the cell of `cfg` with every listener on a loopback port the
/// system picks, runs `f` on it, and stops it. The commands that act on a
/// stopped cell run this way (D4, ADR-026 "Tenant provisioning").
fn on_loopback<T>(
    cfg: &FileConfig,
    f: impl AsyncFnOnce(&process::RunningCell<TokioRuntime>) -> Result<T, CellError>,
) -> Result<T, CellError> {
    let rt = runtime()?;
    let task_rt = rt.clone();
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    rt.block_on(async move {
        let keys = open_keys(cfg).await?;
        let listen = Listen {
            tunnel: loopback,
            internal: loopback,
            health: loopback,
        };
        let (parts, options) = parts(&task_rt, cfg, keys, listen)?;
        let running = process::start_with(&task_rt, parts, options).await?;
        let done = f(&running).await;
        let stopped = running.shutdown(DRAIN).await;
        let out = done?;
        stopped.map(|()| out)
    })
}

/// `fstp-cell first-admin [--email <address>] <out>` (D4, module
/// documentation): records the first admin's invitation and writes its
/// token once to the new file `out`. With `email`, the address becomes
/// the first admin's login email (ADR-026 "First admin email", decided by
/// Daniel on 2026-11-21). Run it while the cell is stopped.
///
/// # Errors
///
/// The first step that fails, as a [`CellError`]. An existing `out` is
/// refused before the cell starts. A cell whose first admin is invited or
/// enrolled already refuses the invitation ([`CellError::Store`]), and so
/// does an address that is another account's login email
/// ([`CellError::Config`]).
pub fn first_admin(cfg: &FileConfig, out: &Path, email: Option<&str>) -> Result<(), CellError> {
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(cfg_err("output file"));
    }
    on_loopback(cfg, async |running| {
        let token = running.first_admin_invitation(email).await?;
        write_new(out, token_text(&token).as_bytes())
    })
}

/// The account id `raw` in the form `fstp-vault verify-first-admin` takes:
/// 32 lowercase hex digits in the groups 8-4-4-4-12, as the onboarding
/// checklist shows it (ADR-026 record of lane L18).
#[must_use]
pub fn account_number(raw: u128) -> String {
    let h = format!("{raw:032x}");
    let (a, rest) = h.split_at(8);
    let (b, rest) = rest.split_at(4);
    let (c, rest) = rest.split_at(4);
    let (d, e) = rest.split_at(4);
    format!("{a}-{b}-{c}-{d}-{e}")
}

/// `fstp-cell admins <file>` (ADR-028 "Verify the first admins", lane
/// L19): writes the account of each tenant admin to the new file, one per
/// line in [`account_number`] form, the first admin first. Before the first
/// admin enrols, its line is the account `provision-tenant` drew. Run it
/// while the cell is stopped, as `first-admin`. An account id is a random
/// id, not an identity attribute (R-NF-02).
///
/// # Errors
///
/// [`CellError::Config`] for an existing file, and the first step that
/// fails, as a [`CellError`].
pub fn admins(cfg: &FileConfig, out: &Path) -> Result<(), CellError> {
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(cfg_err("output file"));
    }
    on_loopback(cfg, async |running| {
        let state = running.engine().state();
        let tenant = &state.engine().tenant;
        let mut list: Vec<u128> = Vec::new();
        if let Some(p) = tenant.provisioning() {
            list.push(p.first_admin.raw());
        }
        if let Some(t) = tenant.state() {
            for a in t.admins() {
                if !list.contains(&a.raw()) {
                    list.push(a.raw());
                }
            }
        }
        let mut text = String::new();
        for a in list {
            text.push_str(&account_number(a));
            text.push('\n');
        }
        write_new(out, text.as_bytes())
    })
}

/// `fstp-cell provision-tenant [--agreements <saas_terms>,<dpa>,<sub_processors>]`
/// (ADR-026 "Tenant provisioning", decided by Daniel on 2026-11-21):
/// records `TenantProvisioned` in the cell's ledger, so the ADR-021 gate
/// reads a real tenant part. A SaaS cell needs the agreement versions the
/// tenant accepted (Q22). A self-hosted cell refuses them. Run it while
/// the cell is stopped, after `init-keys` and before `first-admin`.
///
/// # Errors
///
/// [`CellError::Config`] for agreement versions missing on a SaaS cell or
/// given on a self-hosted one, before the cell starts. Then the first step
/// that fails, as a [`CellError`]. A ledger that holds a tenant part
/// refuses it ([`CellError::Store`]).
pub fn provision_tenant(
    cfg: &FileConfig,
    agreements: Option<fstp_engine::AgreementVersions>,
) -> Result<(), CellError> {
    match (cfg.core.mode, agreements) {
        (config::Mode::Saas, None) | (config::Mode::SelfHosted, Some(_)) => {
            return Err(cfg_err("agreements"));
        }
        _ => {}
    }
    on_loopback(cfg, async |running| {
        running.provision_tenant(agreements).await.map(|_| ())
    })
}

/// `fstp-cell init-keys <out dir>` (ADR-004 record of L4): creates the
/// dedicated custody root and the sealed cell key file in the credentials
/// directory, and writes `anchor.pub` (the composite public key the
/// witness pins) and `ticket.pub` (the Ed25519 public key the vault pins)
/// to `out`, in lowercase hex. An existing key file is refused.
///
/// # Errors
///
/// The first step that fails, as a [`CellError`].
pub fn init_keys(cfg: &FileConfig, out: &Path) -> Result<(), CellError> {
    let path = cfg.credentials_dir.join(keyfile::KEY_FILE);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(cfg_err(keyfile::KEY_FILE));
    }
    let body = keyfile::KeyBody::generate().map_err(|e| CellError::Keys(e.0))?;
    let anchor = body.anchor_public().map_err(|e| CellError::Keys(e.0))?;
    let ticket = body.ticket_public().map_err(|e| CellError::Keys(e.0))?;
    let rt = runtime()?;
    let bytes = rt.block_on(async {
        let custody = fstp_custody::KeydCustody::new(&cfg.key_file_keyd_socket)
            .map_err(|_| cfg_err("key_file_keyd_socket"))?;
        keyfile::create(&custody, cfg.core.cell.0, &body)
            .await
            .map_err(|e| CellError::Keys(e.0))
    })?;
    keyfile::write_atomic(&path, &bytes).map_err(|e| CellError::Keys(e.0))?;
    let line = |b: &[u8]| -> String {
        let mut s: String = b.iter().map(|x| format!("{x:02x}")).collect();
        s.push('\n');
        s
    };
    write_new(&out.join("anchor.pub"), line(&anchor).as_bytes())?;
    write_new(&out.join("ticket.pub"), line(&ticket).as_bytes())
}

/// `copy-key-file <out>` (ADR-004 record of lane L16, Q-L16-3): copies
/// the sealed cell key file to the new file `out` and records it.
///
/// # Errors
///
/// [`CellError::Keys`] naming the step that failed.
pub fn copy_key_file(cfg: &FileConfig, out: &Path) -> Result<(), CellError> {
    let rt = runtime()?;
    rt.block_on(async {
        let custody = fstp_custody::KeydCustody::new(&cfg.key_file_keyd_socket)
            .map_err(|_| cfg_err("key_file_keyd_socket"))?;
        crate::key_copy::copy_key_file(&custody, cfg.core.cell.0, &cfg.credentials_dir, out)
            .await
            .map(|_| ())
            .map_err(|e| CellError::Keys(e.0))
    })
}

/// What the binary was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Serve the cell.
    Serve,
    /// `first-admin [--email <address>] <out>`.
    FirstAdmin {
        /// The new token file.
        out: PathBuf,
        /// The first admin's login email, if any (ADR-026 "First admin
        /// email").
        email: Option<String>,
    },
    /// `init-keys <out dir>`.
    InitKeys(PathBuf),
    /// `admins <out>`: the tenant admins' account ids, for
    /// `fstp-vault verify-first-admin` (ADR-028 "Verify the first admins").
    Admins(PathBuf),
    /// `copy-key-file <out>`: an off-host copy of the cell key file,
    /// recorded in its copy register (ADR-004 record of lane L16).
    CopyKeyFile(PathBuf),
    /// `retire-key-file-copy <id>`: every copy of `id` is destroyed.
    RetireKeyFileCopy(fstp_custody::copies::CopyId),
    /// `restore-keystore [<snapshot id>]`: the snapshot id as 32 hex
    /// digits, or the newest one (ADR-012 record of lane L27).
    RestoreKeystore(Option<[u8; 16]>),
    /// `check-keystore <port>`: open the keystore rows of a restore drill's
    /// scratch cluster at `port`, and write nothing (ADR-012 record of lane
    /// m10/backup-health).
    CheckKeystore(u16),
    /// `check-chain <port> <copy dir> <out>`: check the App chain of a
    /// restore drill's scratch cluster at `port` against the fetched
    /// witness copy in `copy dir`, and write the check line to the new file
    /// `out` (ADR-012 record of lane m10/drill-chain).
    CheckChain {
        /// The scratch cluster's port.
        port: u16,
        /// The fetched witness copy.
        copy: PathBuf,
        /// The new file for the check line.
        out: PathBuf,
    },
    /// `provision-tenant [--agreements <saas_terms>,<dpa>,<sub_processors>]`
    /// (ADR-026 "Tenant provisioning").
    ProvisionTenant {
        /// The agreement versions the tenant accepted (Q22).
        agreements: Option<fstp_engine::AgreementVersions>,
    },
}

/// The longest login email the routes take (`POST /auth/magic/request`).
const MAX_EMAIL: usize = 254;

/// A login email as the routes take it: 1 to 254 bytes with an `@`. The
/// refusal names the rule, never the address (R-NF-02).
fn email_arg(s: &str) -> Result<String, CellError> {
    if s.is_empty() || s.len() > MAX_EMAIL || !s.contains('@') || s.chars().any(char::is_control) {
        return Err(cfg_err("email"));
    }
    Ok(s.to_owned())
}

/// One agreement version: a canonical decimal of 1 or more.
fn version_arg(s: &str) -> Option<u32> {
    let canonical = !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && !s.starts_with('0');
    if !canonical {
        return None;
    }
    s.parse::<u32>().ok()
}

/// `<saas_terms>,<dpa>,<sub_processors>`, each a version of 1 or more.
fn agreements_arg(s: &str) -> Result<fstp_engine::AgreementVersions, CellError> {
    let parts: Vec<&str> = s.split(',').collect();
    let [saas_terms, dpa, sub_processors] = parts.as_slice() else {
        return Err(cfg_err("agreements"));
    };
    let v = |p: &str| version_arg(p).ok_or_else(|| cfg_err("agreements"));
    Ok(fstp_engine::AgreementVersions {
        saas_terms: v(saas_terms)?,
        dpa: v(dpa)?,
        sub_processors: v(sub_processors)?,
    })
}

/// A snapshot id: exactly 32 hex digits.
fn snapshot_id_arg(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(s, 16).ok().map(u128::to_be_bytes)
}

/// A path argument: not empty and not an option.
fn path_arg(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-')
}

/// A port: a canonical decimal from 1 to 65535.
fn port_arg(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0') {
        return None;
    }
    s.parse::<u16>().ok()
}

/// Parses the binary's arguments, without the program name.
///
/// # Errors
///
/// [`CellError::Config`] for any other form.
pub fn parse_args(args: &[String]) -> Result<Command, CellError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => Ok(Command::Serve),
        ["first-admin", out] if !out.starts_with("--") => Ok(Command::FirstAdmin {
            out: PathBuf::from(out),
            email: None,
        }),
        ["first-admin", "--email", email, out] if !out.starts_with("--") => {
            Ok(Command::FirstAdmin {
                out: PathBuf::from(out),
                email: Some(email_arg(email)?),
            })
        }
        ["init-keys", out] => Ok(Command::InitKeys(PathBuf::from(out))),
        ["admins", out] => Ok(Command::Admins(PathBuf::from(out))),
        ["restore-keystore"] => Ok(Command::RestoreKeystore(None)),
        ["restore-keystore", id] => snapshot_id_arg(id)
            .map(|i| Command::RestoreKeystore(Some(i)))
            .ok_or_else(|| cfg_err("arguments")),
        ["check-keystore", port] => port_arg(port)
            .map(Command::CheckKeystore)
            .ok_or_else(|| cfg_err("arguments")),
        ["check-chain", port, copy, out] if path_arg(copy) && path_arg(out) => port_arg(port)
            .map(|port| Command::CheckChain {
                port,
                copy: PathBuf::from(copy),
                out: PathBuf::from(out),
            })
            .ok_or_else(|| cfg_err("arguments")),
        ["provision-tenant"] => Ok(Command::ProvisionTenant { agreements: None }),
        ["provision-tenant", "--agreements", v] => Ok(Command::ProvisionTenant {
            agreements: Some(agreements_arg(v)?),
        }),
        ["copy-key-file", out] => Ok(Command::CopyKeyFile(PathBuf::from(out))),
        ["retire-key-file-copy", id] => fstp_custody::copies::CopyId::parse(id)
            .map(Command::RetireKeyFileCopy)
            .ok_or_else(|| cfg_err("arguments")),
        _ => Err(cfg_err("arguments")),
    }
}

/// Runs `command` over the configuration file of [`CONFIG_ENV`].
///
/// # Errors
///
/// The first step that fails, as a [`CellError`].
pub fn run_command(command: &Command) -> Result<(), CellError> {
    let cfg = load_config()?;
    match command {
        Command::Serve => serve(&cfg),
        Command::FirstAdmin { out, email } => first_admin(&cfg, out, email.as_deref()),
        Command::InitKeys(out) => init_keys(&cfg, out),
        Command::Admins(out) => admins(&cfg, out),
        Command::ProvisionTenant { agreements } => provision_tenant(&cfg, *agreements),
        Command::CopyKeyFile(out) => copy_key_file(&cfg, out),
        Command::RestoreKeystore(id) => restore_keystore(&cfg, *id),
        Command::CheckKeystore(port) => check_keystore(&cfg, *port),
        Command::CheckChain { port, copy, out } => check_chain(&cfg, *port, copy, out),
        Command::RetireKeyFileCopy(id) => {
            crate::key_copy::retire(&cfg.credentials_dir, *id).map_err(|e| CellError::Keys(e.0))
        }
    }
}

/// The cell's `fstp-keyd` client, shared by the engine, the keystore and
/// the erasure task.
#[derive(Clone, Debug)]
pub struct SharedCustody(Arc<fstp_custody::KeydCustody>);

impl fstp_custody::Custody for SharedCustody {
    fn create_root(
        &self,
        label: fstp_custody::RootLabel,
    ) -> impl std::future::Future<Output = Result<fstp_custody::RootRef, fstp_custody::CustodyError>>
    + Send {
        self.0.create_root(label)
    }

    fn wrap(
        &self,
        root: &fstp_custody::RootRef,
        key: &fstp_custody::SealKey,
        aad: &fstp_custody::Aad,
    ) -> impl std::future::Future<
        Output = Result<fstp_custody::WrappedSealKey, fstp_custody::CustodyError>,
    > + Send {
        self.0.wrap(root, key, aad)
    }

    fn unwrap(
        &self,
        root: &fstp_custody::RootRef,
        w: &fstp_custody::WrappedSealKey,
        aad: &fstp_custody::Aad,
    ) -> impl std::future::Future<Output = Result<fstp_custody::SealKey, fstp_custody::CustodyError>>
    + Send {
        self.0.unwrap(root, w, aad)
    }

    fn destroy(
        &self,
        root: &fstp_custody::RootRef,
    ) -> impl std::future::Future<
        Output = Result<fstp_custody::DestroyReceipt, fstp_custody::CustodyError>,
    > + Send {
        self.0.destroy(root)
    }

    fn sign(
        &self,
        key: &fstp_custody::SignKeyRef,
        digest: &[u8; 32],
    ) -> impl std::future::Future<
        Output = Result<fstp_custody::EcdsaSignature, fstp_custody::CustodyError>,
    > + Send {
        self.0.sign(key, digest)
    }

    fn usage_since(
        &self,
        root: &fstp_custody::RootRef,
        cursor: fstp_custody::UsageCursor,
    ) -> impl std::future::Future<
        Output = Result<fstp_custody::UsagePage, fstp_custody::CustodyError>,
    > + Send {
        self.0.usage_since(root, cursor)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// ADR-028 "Verify the first admins", ADR-026 record of lane L18: the
    /// `admins` command takes one file, and an account prints in the
    /// 8-4-4-4-12 hex form `fstp-vault verify-first-admin` reads.
    /// ADR-012 record of lane L27: `restore-keystore` takes no argument
    /// or one snapshot id of 32 hex digits, and refuses any other form.
    #[test]
    fn adr012_cell_restore_keystore_takes_an_optional_snapshot_id() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(matches!(
            parse_args(&s(&["restore-keystore"])),
            Ok(Command::RestoreKeystore(None))
        ));
        assert!(matches!(
            parse_args(&s(&["restore-keystore", &"0f".repeat(16)])),
            Ok(Command::RestoreKeystore(Some(id))) if id == [0x0f; 16]
        ));
        for bad in [
            &["restore-keystore", "0f0f"][..],
            &["restore-keystore", "+f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"],
            &["restore-keystore", "a", "b"],
        ] {
            assert!(parse_args(&s(bad)).is_err());
        }
    }

    /// ADR-012 record of lane m10/backup-health, row "Check: keystore":
    /// `check-keystore` takes exactly one port, a canonical decimal from
    /// 1 to 65535, and refuses any other form.
    #[test]
    fn adr012_bh_cell_check_keystore_takes_a_port() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(matches!(
            parse_args(&s(&["check-keystore", "5546"])),
            Ok(Command::CheckKeystore(5546))
        ));
        assert!(matches!(
            parse_args(&s(&["check-keystore", "65535"])),
            Ok(Command::CheckKeystore(65535))
        ));
        for bad in [
            &["check-keystore"][..],
            &["check-keystore", "0"],
            &["check-keystore", "05546"],
            &["check-keystore", "65536"],
            &["check-keystore", "+5546"],
            &["check-keystore", "5546", "x"],
        ] {
            assert!(parse_args(&s(bad)).is_err(), "{bad:?}");
        }
    }

    /// ADR-012 record of lane m10/drill-chain, row "Check-only commands":
    /// `check-chain` takes exactly a port, a canonical decimal from 1 to
    /// 65535, the directory of the fetched witness copy and the file for
    /// the check line.
    #[test]
    fn adr012_dc_cell_check_chain_takes_a_port_and_a_directory() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_args(&s(&[
                "check-chain",
                "5546",
                "/var/lib/fstp/drill/chain/witness",
                "/var/lib/fstp/drill/chain/check"
            ])),
            Ok(Command::CheckChain {
                port: 5546,
                copy: PathBuf::from("/var/lib/fstp/drill/chain/witness"),
                out: PathBuf::from("/var/lib/fstp/drill/chain/check"),
            })
        );
        for bad in [
            &["check-chain"][..],
            &["check-chain", "5546"],
            &["check-chain", "5546", "/d"],
            &["check-chain", "0", "/d", "/o"],
            &["check-chain", "05546", "/d", "/o"],
            &["check-chain", "65536", "/d", "/o"],
            &["check-chain", "5546", "", "/o"],
            &["check-chain", "5546", "/d", ""],
            &["check-chain", "5546", "--x", "/o"],
            &["check-chain", "5546", "/d", "-o"],
            &["check-chain", "5546", "/d", "/o", "x"],
        ] {
            assert!(parse_args(&s(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn adr028_admins_command_and_account_number_form() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(matches!(
            parse_args(&args(&["admins", "/tmp/a"])),
            Ok(Command::Admins(_))
        ));
        assert!(parse_args(&args(&["admins"])).is_err());
        assert!(parse_args(&args(&["admins", "/a", "/b"])).is_err());
        assert_eq!(
            account_number(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        assert_eq!(account_number(1), "00000000-0000-0000-0000-000000000001");
    }

    /// D4, ADR-026 "Tenant provisioning" and "First admin email" (decided
    /// by Daniel on 2026-11-21): the binary takes no argument,
    /// `first-admin [--email <address>] <file>`, `init-keys <dir>` or
    /// `provision-tenant [--agreements <a>,<b>,<c>]`, and refuses any
    /// other form. A refused email or version names its rule and never
    /// quotes the argument (R-NF-02).
    #[test]
    fn adr026_binary_takes_its_command_forms() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse_args(&s(&[])).unwrap(), Command::Serve);
        assert_eq!(
            parse_args(&s(&["first-admin", "/tmp/t"])).unwrap(),
            Command::FirstAdmin {
                out: PathBuf::from("/tmp/t"),
                email: None
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "first-admin",
                "--email",
                "admin@example.test",
                "/tmp/t"
            ]))
            .unwrap(),
            Command::FirstAdmin {
                out: PathBuf::from("/tmp/t"),
                email: Some("admin@example.test".to_owned())
            }
        );
        assert_eq!(
            parse_args(&s(&["init-keys", "/tmp/d"])).unwrap(),
            Command::InitKeys(PathBuf::from("/tmp/d"))
        );
        assert_eq!(
            parse_args(&s(&["provision-tenant"])).unwrap(),
            Command::ProvisionTenant { agreements: None }
        );
        assert_eq!(
            parse_args(&s(&["provision-tenant", "--agreements", "1,2,3"])).unwrap(),
            Command::ProvisionTenant {
                agreements: Some(fstp_engine::AgreementVersions {
                    saas_terms: 1,
                    dpa: 2,
                    sub_processors: 3,
                })
            }
        );
        for bad in [
            &["first-admin"][..],
            &["first-admin", "--email"],
            &["first-admin", "--email", "a@b"],
            &["first-admin", "--email", "no-at-sign", "/tmp/t"],
            &["first-admin", "--email", "", "/tmp/t"],
            &["first-admin", "/tmp/t", "--email", "a@b"],
            &["serve", "x"],
            &["init-keys", "a", "b"],
            &["provision-tenant", "--agreements"],
            &["provision-tenant", "--agreements", "1,1"],
            &["provision-tenant", "--agreements", "1,1,0"],
            &["provision-tenant", "--agreements", "1,01,1"],
            &["provision-tenant", "--agreements", "1,1,1,1"],
            &["provision-tenant", "x"],
        ] {
            match parse_args(&s(bad)) {
                Err(CellError::Config(ConfigError::Invalid(rule))) => {
                    for arg in bad.iter().filter(|a| a.len() > 2) {
                        assert!(!rule.contains(*arg), "R-NF-02: {rule} quotes {arg}");
                    }
                }
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    /// D4, design section 8.3: a SaaS token is written as two halves on
    /// two lines, a self-hosted token as one line.
    #[test]
    fn adr026_first_admin_token_text_has_one_line_per_half() {
        let saas = process::FirstAdminToken {
            first: [0xab; 32],
            second: Some([0x01; 32]),
        };
        assert_eq!(
            token_text(&saas).as_str(),
            format!("{}\n{}\n", "ab".repeat(32), "01".repeat(32))
        );
        let own = process::FirstAdminToken {
            first: [0xcd; 32],
            second: None,
        };
        assert_eq!(token_text(&own).as_str(), format!("{}\n", "cd".repeat(32)));
    }

    /// I-24, ADR-012 record of lane m10/saas-declare (lead answers of
    /// 2026-11-25): a cell that takes `control_plane` declarations refuses
    /// to start without a pinned, decodable `restore-declaration-keys` file
    /// of composite keys, with a plain refusal that names the file. A
    /// `witness_key` cell reads none.
    #[test]
    fn i24_control_plane_cell_refuses_to_start_without_a_declaration_pin() {
        let tag: String = fstp_crypto::random_array::<4>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = std::env::temp_dir().join(format!("fstp-cell-pin-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        let refused = Err(CellError::Config(ConfigError::Invalid(
            "restore-declaration-keys",
        )));
        let saas = config::RestoreDeclarations::ControlPlane;
        assert_eq!(read_declaration_keys(&dir, saas), refused, "no file");
        assert_eq!(
            read_declaration_keys(&dir, config::RestoreDeclarations::WitnessKey),
            Ok(Vec::new())
        );
        let file = dir.join("restore-declaration-keys");
        std::fs::write(&file, b"zz\n").unwrap();
        assert_eq!(read_declaration_keys(&dir, saas), refused, "no hex");
        std::fs::write(&file, config::encode_receipt_keys(&[vec![1; 10]])).unwrap();
        assert_eq!(
            read_declaration_keys(&dir, saas),
            refused,
            "no composite key"
        );
        let key = fstp_crypto::composite::generate().unwrap();
        let keys = vec![key.public_key().to_bytes().to_vec()];
        std::fs::write(&file, config::encode_receipt_keys(&keys)).unwrap();
        assert_eq!(read_declaration_keys(&dir, saas), Ok(keys));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// I-24, ADR-012 record of lane m10/saas-declare (decided by Daniel on
    /// 2026-12-21): a configuration shaped like the one `fstp-admin`
    /// renders for the pilot cell, `"mode":"saas"` with
    /// `"restore_declarations":"witness_key"`, takes `witness_key`
    /// declarations. Its start needs no `restore-declaration-keys` file, as
    /// the pilot's local witness signs declarations with its receipt key.
    /// The member decodes both values and refuses any other by name.
    #[test]
    fn i24_pilot_shaped_cell_starts_without_restore_declaration_keys() {
        let pilot = config::decode_file(config::file_tests::file("").as_bytes()).unwrap();
        assert_eq!(pilot.core.mode, config::Mode::Saas);
        assert_eq!(
            pilot.core.restore_declarations,
            config::RestoreDeclarations::WitnessKey
        );
        let empty = std::env::temp_dir().join("fstp-cell-pin-none-does-not-exist");
        assert_eq!(
            read_declaration_keys(&empty, pilot.core.restore_declarations),
            Ok(Vec::new())
        );
        assert_eq!(
            crate::engine::startup::check_declaration_pin(
                pilot.core.restore_declarations,
                true,
                &[]
            ),
            Ok(())
        );
        let with = |v: &str| {
            config::decode_file(
                config::file_tests::file("")
                    .replacen(
                        "\"restore_declarations\":\"witness_key\"",
                        &format!("\"restore_declarations\":\"{v}\""),
                        1,
                    )
                    .as_bytes(),
            )
            .map(|c| c.core.restore_declarations)
        };
        assert_eq!(
            with("control_plane"),
            Ok(config::RestoreDeclarations::ControlPlane)
        );
        assert_eq!(
            with("witness_key"),
            Ok(config::RestoreDeclarations::WitnessKey)
        );
        assert_eq!(
            with("receipt"),
            Err(ConfigError::Invalid("restore_declarations"))
        );
    }

    /// I-24, ADR-012 record of lane m10/saas-declare (decided by Daniel on
    /// 2026-12-21, item 7b): the configuration file without
    /// `restore_declarations` is refused by name, so no SaaS cell takes
    /// receipt-key declarations by omission.
    #[test]
    fn i24_cell_config_file_requires_restore_declarations() {
        let without = config::file_tests::file("").replacen(
            "\"restore_declarations\":\"witness_key\",",
            "",
            1,
        );
        assert!(!without.contains("restore_declarations"));
        assert_eq!(
            config::decode_file(without.as_bytes()).map(|c| c.core.restore_declarations),
            Err(ConfigError::MissingMember("restore_declarations"))
        );
    }
}
