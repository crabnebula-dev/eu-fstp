# ADR-028: Operator tool and host configuration

Status: Proposed. Drafted 2026-11-21 by lane L19 `prod/fstp-admin`; lead readings recorded on 2026-11-22. Rows marked "Decided by Daniel on 2026-11-21" record his direction. Every other row is interim, pending Daniel. The rows were written before the code, as CLAUDE.md asks.

## Context

Daniel, 2026-11-21: "This all sounds very complicated to use, people shouldn't need a PhD to run this platform. It should be runnable by two people, and usability should win over security theater."

- Two operators run a host. One technical admin uses SSH and a terminal and is not a cryptographer. One non-technical person uses only the web app.
- The production guide asked the admin to write six configuration files by hand, mint about thirty certificates, create PostgreSQL roles, register keys with the witness and order a dozen commands. Several steps had no instructions at all, such as the database roles, the migrations and the witness keys.
- The pilot must stay close to production, so the tool is the one production will use.
- Applicant-facing invariants stay untouched. This ADR removes operator ceremony only.
- The design of the cell's files is ADR-026. The key file and custody are ADR-004. Backups are ADR-012. The edge and routes are ADR-009.

## Decision

| Topic | Choice | Basis |
| --- | --- | --- |
| One operator command | A new in-house binary `fstp-admin` in the crate `crates/fstp-admin`, with no new third-party dependency. Subcommands: `setup`, `status`, `start`, `stop`, `backup`, `restore`, `backup-keys`, `route add`, `route remove`, `route list`, `erase-identity`, `renew` | Decided by Daniel on 2026-11-21 |
| One configuration file | `/etc/fstp/fstp.json`, readable multi-line JSON decoded by `fstp-json`. Few required members: `domain`, `operator_email`, `mail` and the paths that differ from the defaults. `fstp-admin` writes every service's own configuration from it. No operator writes a per-service file | Decided by Daniel on 2026-11-21 |
| Plain route changes | `fstp-admin route add`, `remove` and `list` wrap the route commands of `fstp-control` (lane L15). Each change is logged | Decided by Daniel on 2026-11-21 |
| Simple key backup | `fstp-admin backup-keys <dest>` wraps the off-host copy of `fstp-keyd` (lane L16). It writes one passphrase-sealed copy file per custody entry, with the copy id in a text file beside it. The second custodian stays optional and documented, not part of `setup` | Decided by Daniel on 2026-11-21 |
| Setup is resumable | `setup` runs named steps in a fixed order. Each step checks its own result first and skips when it is done, saying so. A step's completion is recorded in `<state_dir>/admin/steps`. A failed step stops the run, names what to fix, and the next run starts there | Interim reading |
| Service configs are generated, never parsed back | `fstp-admin` renders each service's file and then checks it with that service's own rules where it can. It never rewrites a service's loader. The vault's file is written in its canonical one-line form | Interim reading |
| No service library in `fstp-admin` | `fstp-admin` links no service crate (`fstp-cell`, `fstp-vault`, `fstp-witness`, `fstp-keyd`) and no custody client. Nor `fstp-control`. Layering rules 2, 3 and 7 of the M3 design forbid most of them. Every key operation runs in the service's own binary: `fstp-cell init-keys`, `fstp-vault init-keys`, `fstp-witness init-keys`, `fstp-backup init-keys` and `fstp-keyd export` | M3 design section 2.4 |
| Witness key commands | `fstp-witness` gains `init-keys <dir>`, which creates its receipt key file through its own custody entry and writes `receipt.pub`, and `register <cell> <cell-ca.pem> <app-anchor.pub> <vault-anchor.pub>`, which registers a cell in a self-hosted witness's file store with the witness stopped. Before this, the receipt key file had no command at all | ADR-004 part 2 "Self-hosted witness receipt key"; interim reading |
| One-host witness | A single-host pilot runs its witness in the self-hosted file-store form, on loopback. No witness database is needed | ADR-010 open point 6; interim reading |
| Witness custody | The witness has its own `fstp-keyd` entry, with its own passphrase, as ADR-004 asks. On `main` no `fstp-keyd` socket serves the ControlPlane chain, and the `control` role of lane L15 is read as serving the route feed only. Until Daniel decides, `setup` stops at the witness step on a host with real `fstp-keyd`, and says why | ADR-004 part 2; open point |
| Custody entries | Four `fstp-keyd` entries per host: `cell` (App and CellBackup chains), `cell-keys` (the dedicated root of the cell key file), `vault` (Vault chain) and `witness` (ControlPlane). Each has its own volume, socket directory and random passphrase. The app cluster's backups use the console socket of `cell`, the vault cluster's backups that of `vault` | ADR-004; ADR-009 B9; R-NF-08 |
| Several `fstp-keyd` on one host | `fstp-keyd` serves the fixed paths `/var/lib/fstp-keyd` and `/run/fstp-keyd`. The systemd template unit `fstp-keyd@.service` maps `/var/lib/fstp-keyd-<entry>` and `/run/fstp-keyd-<entry>` onto them with `BindPaths=`. `fstp-keyd` itself is unchanged | Interim reading |
| Passphrases | `setup` draws each passphrase from the system random source and stores it as a root-only file under `/etc/fstp/keyd`, loaded with `LoadCredential=`. So the host boots unattended. `setup` tells the admin once to copy the four passphrases off the host. `backup-keys` copies are useless without them. Amended on 2026-11-24 (part 3 of the record of lane `m10/guard-key`): `backup-keys` writes the passphrases beside its guarded copies, and `setup` no longer asks for a separate copy. Encrypting the credentials to a TPM with `systemd-creds` is a later step | R-NF-05; ADR-004 part 2 "Unattended boot"; interim reading |
| Verify the first admins | `fstp-admin verify <account> [<file>]` asks for the family names, given names, date of birth and issuing state the technical admin checked in person, or reads them from a JSON file. It stops the vault, runs `fstp-vault verify-first-admin <account> <file>` (lane L13b) through a root-only file it deletes afterwards, and starts the vault again. It never prints or logs the details. `status` names it as the next thing to do once setup is complete | Coordinator, 2026-11-21; lane L13b interface pending |
| Routes kept current | `setup` adds the host's own route. `renew` issues the tunnel certificates again before they end and then puts the new pins into the route at once. `status` flags a route whose pins differ from the current certificates. The route feed pins one certificate per endpoint, so a renewal has a gap of one edge restart at most. `fstp-admin route` stays for rare manual cases | Coordinator, 2026-11-21 |
| Certificates | `setup` runs five private CAs on the host: the application cluster CA, the vault cluster CA, the cell CA, the tunnel CA and the witness CA. Their keys are root-only files under `/etc/fstp/ca`. Client certificates live seven days (`fstp_pki::cert::CLIENT_MAX_LIFETIME`). A daily `fstp-admin renew` timer renews any certificate with less than three days left and restarts the services that read it | ADR-005 D2; ADR-009 certificate table; interim reading |
| Cell CA key | ADR-009 puts the cell CA key in the cell's custody entry, created by the cell at first start. The cell does not do that yet, so `fstp-admin` holds it as a file, like the other host CAs | ADR-009; open point |
| Public origin certificate | The admin names a certificate and key for `<domain>` and `id.<domain>` from a public CA, for example from certbot. Without one, `setup` makes a self-signed origin and `status` says, as its next thing to do, that browsers will refuse it | Interim reading |
| PostgreSQL | `setup` creates two clusters with `initdb`, an application cluster and a vault cluster, each on loopback with its own CA, a server certificate whose OU names its kind, and `hostssl` lines with `scram-sha-256` and `clientcert=verify-full` only. No Unix socket. The superuser `fstp_super` logs in over loopback TLS with its client certificate, as `HBA_SUPERUSER_LINE` says. `fstp-admin` sets the login passwords and creates the empty database with CONNECT grants through `psql`, as the world harness does | ADR-005; ADR-011; I-82; I-83 |
| Database provisioning | `fstp-pgagent` gains the host command `run-job <job> [<database>]`. It runs one non-destructive job on the local cluster through the agent's own executor: `harden`, `create-database`, `create-roles`, `revocations`, `write-hba` and `grants`. No word names a destructive job, so those still need two approvals. `fstp-admin` renders no role plan, revocation, grant or `pg_hba` line of a cell itself | ADR-011 job table; interim reading |
| Layering | Rules 2, 3 and 7 of the M3 design keep `fstp-vault`, `fstp-cell` and `fstp-custody` out of reach. `fstp-control` and `fstp-witness` reach `fstp-custody`, so `fstp-admin` links neither. It depends on `fstp-json`, `fstp-crypto`, `fstp-pki` and `fstp-pgwire` only | M3 design section 2.4 |
| Migrations | `fstp-admin` reads each migration set from the installed directory `<share_dir>/migrations/{app,vault}`, files named `NNNN_name.sql`, and runs them as the database's migrator role. Applied versions are recorded in the admin state. A re-run of `setup` after an upgrade applies only the new files. A celltest ties the installed files to `fstp_pgstore::MIGRATIONS` and `fstp_vault::MIGRATIONS` | Design section 4.6; interim reading |
| Tenant provisioning | `setup` does not run `fstp-cell provision-tenant` on a pilot. Lane L12 records that a provisioned pilot cannot be activated yet. The configuration keeps `organisation_active` until then | ADR-026 "Tenant provisioning" |
| First admin | `setup` runs `fstp-cell first-admin` once, with `--email <operator_email>` where the cell supports it (lane L12). It writes the token file under `/root` with mode 0600 and prints only its path, never the token | D4; ADR-026 "First admin email" |
| Services | `setup` writes one systemd unit per service and starts them in dependency order: the keyd entries, PostgreSQL, the witness, the vault, the cell, the edge, then the backup timers. A `direct` mode starts the same processes without systemd, for a development machine and the end-to-end test. It is refused unless `FSTP_DEPLOYMENT_MODE=development` | Interim reading |
| Custody simulator | In `direct` mode only, the configuration may name `fstp-custody-sim` in place of `fstp-keyd`. Roots then live in memory and die with the process. This is the test seam of every other end-to-end test of the stack | Test seam; interim reading |
| Status | `fstp-admin status` prints one screen: each service with running or not, its health where it has a health check, the age of the newest base backup, the days left on the certificates, and one line "Next:" with the single most urgent thing to do | Decided by Daniel on 2026-11-21 (one screen); wording interim |
| Exit codes | 0 success. 1 something failed that the admin can fix and retry. 2 a refused configuration or argument. 3 `status` found a problem. 4 the step waits on a part that is not built yet | Interim reading |
| Human output (R-NF-02) | R-NF-02 bans free text on stdout and stderr in shipped crates. It is written for services, whose logs leave the host. `fstp-admin` is an interactive operator tool. Proposed exception: its human output goes through the one module `crates/fstp-admin/src/say.rs`, whose sentences are fixed text with typed slots (paths, service names, step names, counts). No slot ever holds an email address, a passphrase, a token, proposal content or an identity attribute. The R-NF-02 source scan (`crates/fstp-obs/tests/r_nf_02_shipped_source.rs`) admits the three functions `out`, `err` and `ask` of that module and nothing else. Interim, pending Daniel | R-NF-02; proposed exception |
| Logging of route changes | Each route change appends one line to `<state_dir>/admin/routes.log`: the time, the action, the host and the cell id. The route feed of lane L15 keeps its own audit chain | Interim reading |
| Erase an identity | `fstp-admin erase-identity <account>` stops the vault, runs `fstp-vault erase-identity`, and starts the vault again, also when the erasure failed | ADR-004 record of lane L13 |
| Backups | `fstp-admin backup` runs a base backup of both clusters now. `fstp-admin restore` stops the services, restores both clusters into new data directories, swaps them in, and starts the services. Backups need `backup.bucket`. Without it `status` names backups as the next thing to do | ADR-012 |
| Routes before lane L15 | On `main` the edge reads a route file. Until lane L15 merges, `fstp-admin route` edits that file and restarts the edge. Afterwards it calls `fstp-control route add` and `remove`. The seam is `crates/fstp-admin/src/route.rs` (`ROUTE_FEED`). With it on, `setup` also creates a `control` custody entry, the feed key (`fstp-control init-route-feed`), the `fstp-control route-feed` service and the feed form of `edge.json`. That mode passed the end-to-end test against `origin/prod/route-feed` at `dbed9a03` in a local trial merge. When lane L15 lands, turn `ROUTE_FEED` on, add `fstp-control` to the binaries of `tests/l19_admin_setup_e2e.rs` and of the CI devstack build | ADR-009 L15 |

## Record of 2026-11-22: the lead's readings

The lead answered the open questions of the first draft. Each row below is a lead reading of 2026-11-22 unless it says otherwise. Where a row above says otherwise, this record wins.

| Topic | Reading | Basis |
| --- | --- | --- |
| Human output | Accepted: the R-NF-02 exception for the three writers of `say.rs` | Lead reading, 2026-11-22 |
| CA keys | Accepted: the five host CA keys, the cell CA included, stay root-only files for now | Lead reading, 2026-11-22 |
| Passphrases | Accepted: root-only `LoadCredential=` files, so the host boots unattended. `setup` tells the admin once to copy them off the host. Amended on 2026-11-24: `backup-keys` copies them off the host beside the guarded copies (part 3 of the record of lane `m10/guard-key`) | Lead reading, 2026-11-22; decided by Daniel on 2026-11-24 |
| One-host witness | Accepted: the self-hosted file-store witness on the pilot | Lead reading, 2026-11-22 |
| Database provisioning | Accepted: `fstp-pgagent run-job`, non-destructive jobs only | Lead reading, 2026-11-22 |
| Renewal | Accepted: a daily `renew` timer at 03:30 local time. The backup timer runs at 02:30 | Lead reading, 2026-11-22 |
| Witness custody | `fstp-keyd` gains the role `witness`: socket `witness.sock`, group variable `FSTP_KEYD_GROUP_WITNESS`, usage code 6, the ControlPlane chain only, no CA sign key. The witness entry serves that socket, so `setup` completes under real `fstp-keyd`. The `control` role of lane L15 stays the route feed's | Lead reading, 2026-11-22; ADR-004 part 2 "Self-hosted witness receipt key"; R-NF-08 |
| Migrations | Applied versions live in `fstp_migrate.schema_migrations`, in the runner's shape: version, name, SHA-256 of the file and statement count. Versions that ran before the set's ledger migration created the table are recorded once it exists. A recorded version whose file changed is refused. The admin state no longer tracks them | Lead reading, 2026-11-22; I-16 |
| Setup order | ADR-026 record of lane L18: `init-keys`, `provision-tenant --agreements`, `first-admin --email`, then start. The configuration member `agreements` names the three versions, default `1,1,1`, and `setup` prints what it recorded. The agreement texts stay `TODO(legal)` | ADR-026 record of lane L18 |
| `organisation_active` | Gone, as lane L18 removed it from the cell | ADR-026 record of lane L18 |
| Admin accounts | `fstp-cell admins <file>` writes the tenant admins' accounts in the 8-4-4-4-12 form `verify-first-admin` takes, the first admin first. It opens the ledger as `first-admin` does, so it runs with the cell stopped, for a few seconds. `setup` reads the list after `first-admin`, `fstp-admin verify` and `fstp-admin admins` read it again, and `status` shows the last list with each admin's verification. Interim: a running cell offers no read path to a second process, since each ledger open draws a new key generation | Lead reading, 2026-11-22 (account ids in `status`); interim reading of the mechanism |
| Verify the first admins | `fstp-admin verify` with no argument reads the admins and asks, for each one not verified, the document type, the names, the date of birth and the three-letter issuing state, and the confirmation of the three checks. It writes the file form of `fstp-vault verify-first-admin` (method `manual`, no document number) to a root-only file, stops the vault, runs the command, starts the vault and deletes the file. `verify <account> <file>` passes a file of that form through | ADR-008; lane L13b |
| Who acts next | `status` names the actor of the next step: the host admin, or the web admins (enrolment, the second admin's invitation by mail, then after verification the signatory grants, the onboarding steps and the opening) | ADR-026 record of lane L18 |
| Route feed | On, since lane L15 merged: `route::ROUTE_FEED` is true, and the CI devstack build and the end-to-end test include `fstp-control` | Lead reading, 2026-11-22 |
| Key copies | `backup-keys` runs `fstp-keyd export` of lane L16, now on `main` | ADR-004 record of lane L16 |

## Record of lane L20 `prod/operator-web`: the System page

Written by lane L20 before its code. Daniel, 2026-11-21: the platform must be runnable by two people, one technical and one who uses only the web app, and anything that person needs must be on a web page. Each row is a lane reading under that rule unless it says "Interim, pending Daniel".

| Topic | Reading | Basis |
| --- | --- | --- |
| The page | A new page `/app/admin/system` in the staff app, for tenant admins. It says in plain words whether everything runs, when the last backup and key copy ran, when the next certificate renewal is due, which admins are verified, and whether outgoing mail works. Each row is green, amber or red. A row that is not green names who acts, the host admin or the reader, and what to tell them | Usability rule of 2026-11-21 |
| Data path | `fstp-admin` writes one small host status file. The cell reads it read-only from the path that the new optional member `host_status` of `cell.json` names. No socket, no listener and no new privilege are added, and neither side links the other | ADR-028 "No service library in `fstp-admin`"; layering rules 2, 3 and 7 |
| Who writes it | `fstp-admin status`, `backup`, `renew`, `backup-keys` and the end of `setup`, and a new command `fstp-admin report`, which only writes the file. A timer `fstp-admin-report` runs `report` every 15 minutes. `report` asks nothing and exits 0, or 1 when it cannot write the file | Usability rule (scriptable host commands) |
| Where it lives | `<state>/status/host.json`, by default `/var/lib/fstp/status/host.json`. The directory is mode 0755 and the file 0644, written to a temporary file and renamed. It holds no secret, so every local user may read it. `fstp-admin` writes its path into `cell.json` | R-NF-02 |
| Grammar | `fstp_obs::host_status`: one JSON object, version 1, at most 4 KiB, with a closed member set. Every value is an integer, a boolean, `null` or one word of a closed list. No member holds free text, a name, an address, a path, an account or a domain. The decoder refuses an unknown, missing or repeated member, and its error never quotes the input | R-NF-02; CLAUDE.md fuzz rule |
| Members | `version` (1); `written_at` (Unix seconds); `setup_done`; `parts`, with `cell`, `vault`, `witness`, `edge`, `databases` and `keys`, each `running`, `unhealthy` or `stopped`; `backups_configured`; `last_backup` (the older of the two clusters' newest base backups, Unix seconds or `null`); `last_key_copy` (Unix seconds or `null`); `last_vault_erasure` (the last `fstp-admin erase-identity`, Unix seconds or `null`); `certificate_days` (whole days until the first host certificate ends, or `null`); `self_signed`; `route` (`current`, `mismatch` or `unknown`); `next` (the one next thing `status` names, as a word) | ADR-028 "Status" |
| Home of the grammar | `fstp-obs`, the crate of closed operator events, which depends on `fstp-json` only. `fstp-admin` and `fstp-cell` both depend on it. This amends the row "Layering": `fstp-admin` depends on `fstp-json`, `fstp-crypto`, `fstp-pki`, `fstp-pgwire`, `fstp-migrate` and `fstp-obs`. `fstp-obs` gains its first parser, so it gains a fuzz project with the target `host_status_decode` | R-NF-02; CLAUDE.md fuzz rule |
| Facts the cell adds | The cell answers, so it runs. The vault runs when it answers `epoch`, a question that names nobody. Outgoing mail works when the ADR-027 channel probe passes: the relay's TLS greeting, at the read, within 10 seconds. A cell with no relay says so. It also names the newest entry of its own erasure log, its completion or its request | ADR-027 "Channel probe" |
| Age of the file | The read carries the file's `written_at` and the cell clock. A report older than one hour shows as a problem of its own: the host stopped reporting. The host rows then say "as of" that time. A missing or unreadable file is a problem too, and names `fstp-admin report` as the fix. The one-hour limit is Interim, pending Daniel | Usability rule |
| Read operation | `tenant.system`, `GET /api/v1/admin/system`, read rule `TenantAdmin`, no MCP tool, no step-up. It changes nothing and holds no personal data. Its `tenant.` name puts it among the onboarding operations, so the ADR-021 setup gate admits it before activation, when the page matters most | R-NF-02; SA-09; ADR-021 |
| Lights | The page's model decides each light from the facts. Backups: amber after 36 hours, as `status` says, red after 72 hours or with none. Certificates: amber under 2 days left, since the night renewal then failed once, red under 1 day. A route whose pins differ, and a self-signed public certificate, are amber. Mail that fails and a vault that does not answer are red. The thresholds beyond `status` are Interim, pending Daniel | ADR-028 "Status"; "Renewal" |
| Key copies | The runbook asks for a new key copy after each erasure, since an older copy still holds the erased key. The key copy is amber when the newest copy is older than the last erasure of the cell (its erasure log) or of the vault (`fstp-admin erase-identity`, recorded in the admin state). `status` then names the key copy as its next thing. `status` sees only the vault erasures it ran: the cell's erasure log lives in the sealed ledger, so only the page sees cell erasures. Otherwise a key copy does not age, since the custody roots change only when `setup` creates them. Coordinator, 2026-11-22 | ADR-028 "Simple key backup"; runbook |
| Admins | The page lists each tenant admin with "verified" or "not verified yet" from `tenant.list_admins`, and links to the onboarding checklist of lane L18 for the steps. It does not repeat the checklist | ADR-026 record of lane L18 "Checklist page" |

Tests: `r_nf_02_host_status_round_trips`, `r_nf_02_host_status_holds_no_free_text`, `r_nf_02_host_status_refuses_bad_input`, `r_nf_02_host_status_errors_never_quote_bytes` (`fstp-obs`); `adr028_l20_report_writes_the_status_file`, `adr028_l20_findings_map_to_the_file` and `adr028_l20_cell_json_names_the_status_file` (`fstp-admin`); `adr028_l20_config_takes_host_status` and `adr028_l20_host_status_read_states` (`fstp-cell`); `adr028_l20_system_read_is_tenant_admin_only` and `r_nf_02_system_reply_holds_no_free_text` (`fstp-access`); `adr028_l20_host_next_words_are_the_reply_words` and the TH-26 reply shape check of `tenant.system` (`fstp-api-core`); `i84_reference_and_registry_name_the_same_operations` with the reference row of `tenant.system` (`fstp-api-testkit`); the web tests of `web/test/l20_system_page.test.ts`; and the fuzz target `host_status_decode`.

Open points of lane L20, each Interim, pending Daniel:

1. `SPEC/01-requirements/` names no requirement for what operators see of a running cell. The page claims R-NF-02 for the file and R-NF-03 for the page. A requirement such as "a tenant admin sees the health of the cell, its backups, certificates and mail on a web page" would let tests claim it.
2. The one-hour age limit of the host report, and the light thresholds beyond those of `status`.
3. Answered by the coordinator on 2026-11-22: a key copy older than the last erasure is amber. Open: `fstp-admin status` sees vault erasures only, not the cell's.
## Record of lane L27 `prod/snapshot-ops`, 2026-11-22: keystore snapshots

Written by lane L27 before its code. The snapshots themselves are ADR-012 (records of lanes L17 and L27). Every row is interim, pending Daniel, unless it says otherwise.

| Topic | Reading | Basis |
| --- | --- | --- |
| Turned on with backups | With `backup` in `fstp.json`, `setup` writes `object_store` into `cell.json` and `vault.json`, the same bucket, endpoint, port and region as the backups. Without it neither file names one, and both processes keep the fallback of ADR-012. No new member in `fstp.json` | Usability rule of 2026-11-21 |
| Credentials | `setup` copies the two object store key files into the cell's and the vault's credentials directories as `s3-access-key-id` and `s3-secret-access-key`, owned by each service's user, mode 0600. On the pilot this is the backup credential. A credential limited to `<cell>/keystore/` waits on ADR-005 V15 | ADR-012 "Writer and upload" |
| Snapshot keys | Each process creates its snapshot key file itself at its next start (ADR-004 record of lane L17, row "Genesis"). `setup` runs no extra step. `backup-keys` copies the credentials directories' key files as before | ADR-004 record of lane L17 |
| Restore | `fstp-admin restore` restores both clusters, starts the two clusters, runs `fstp-vault restore-keystore`, then `fstp-cell restore-keystore`, then starts every service. Each prints `done` once its keys open, from the restored database or the newest snapshot. A keystore that opens from neither stops the restore with exit 1 and names the service, and the services stay stopped | ADR-012 record of lane L27, row "Restore order" |
| Status | `status` shows one line per process: when its last keystore snapshot verified, or that the last one failed. A failure, or no verified snapshot in 36 hours on a host with backups, makes it the next thing to do: read the service's log and run `fstp-admin start`, since a start takes a snapshot a minute later | ADR-028 "Status" |
| System page | `fstp_admin::status::snapshot_status` returns the same facts for the host status file of lane L20 (`fstp_obs::host_status`), which was not on `main` when this lane started. The seam is that function; lane L20's file takes it at merge | Lane L20 |
| Dependencies | `fstp-admin` gains `fstp-obs` for the status file codec (`fstp_obs::snapshot_status`). It still reaches no custody, service or control crate | ADR-028 "Layering" |

Tests, written before the code: `adr028_setup_turns_snapshots_on_with_backups` and `adr028_status_names_a_failed_keystore_snapshot` in `fstp-admin`.

## Open questions for Daniel (first draft, answered by the record above)

1. The R-NF-02 exception for `fstp-admin`'s human output (row "Human output").
2. The witness's ControlPlane custody entry (row "Witness custody"). Without a decision, a real host cannot run its witness under `fstp-keyd`.
3. File CA keys on the host, including the cell CA (rows "Certificates" and "Cell CA key").
4. Passphrases stored as host credentials, with the admin asked to copy them off the host (row "Passphrases").
5. The self-hosted file-store witness on a single-host SaaS pilot (row "One-host witness").
6. Restarting the services daily for certificate renewal, since they read certificates at start only.

## Consequences

- The production guide becomes a short how-to built around `fstp-admin`. The per-service detail moves to `docs/guide/production-reference.md`.
- A host has one file to edit and one command to run.
- `fstp-admin` holds no key material of a chain. It holds the five host CA keys and the passphrase credentials, as root-only files.

## Record of lane L26 `prod/display-names`, 2026-11-22: lanes L20 and L27 joined

The coordinator asked lane L26 to integrate lane L20 (`prod/verification-request`, with the System page) and lane L27 (`prod/snapshot-ops`, PR 43) on one branch. Each row is a lane reading under the usability rule of 2026-11-21, pending Daniel.

| Topic | Reading | Basis |
| --- | --- | --- |
| Host status file | `fstp_obs::host_status` gains four members: `last_app_snapshot` and `last_vault_snapshot` (the last verified keystore snapshot of the cell and of the vault, Unix seconds or `null`), and `app_snapshot_failed` and `vault_snapshot_failed` (the last try failed). The version stays 1, since no file of L20's grammar left a test world. The fuzz seed of `host_status_decode` follows | Record of lane L20, row "Members"; record of lane L27, row "Status on the System page" |
| Writer | `fstp-admin report`, `status` and the other writers fill the four members from `fstp_admin::status::snapshot_status`, the seam of lane L27. The next word `keystore_snapshot` joins the closed list, after `backup`, as `status` orders it | Record of lane L27, row "Status" |
| Reply | `tenant.system` carries the four facts in `host`, as instants and flags. `keystore_snapshot` is a word of the reply's `next` | R-NF-02 |
| Page row | The System page gains the row "Key store snapshots" beside the key copy. Red when the last try of either process failed. Amber when either has none, or the older one is over 36 hours old, as `status` reads it. Green with the age of the older one. Without backups it is green and says the snapshots start with backups, since the backups row already asks for them. Who acts: the host admin, who runs `fstp-admin status`, reads the named service's log, then runs `fstp-admin start` | Usability rule; record of lane L27, row "Status" |

Tests: `adr028_l26_snapshots_reach_the_host_status_file` and `adr028_status_names_a_failed_keystore_snapshot` (`fstp-admin`); the snapshot cases of `r_nf_02_host_status_refuses_bad_input` and the round trip (`fstp-obs`); `adr028_l20_host_status_read_states` (`fstp-cell`); `r_nf_02_system_reply_holds_no_free_text` (`fstp-access`); `adr028_l26_keystore_snapshot_row` (`web/test/l20_system_page.test.ts`).

## Record of lane `m10/guard-key`, 2026-11-23: the second custodian and its pairing

Written before the code. Daniel decided on 2026-11-23 that the second custodian becomes required and guards the key copies (ADR-004, "The guard key of Q-L16-1 (F-018)"). He accepted one machine more that stays on, one pairing at setup and one configuration member naming the custodian. Every row is interim, pending Daniel, unless it says otherwise. The row "Simple key backup" above is amended: the second custodian is no longer optional.

| Topic | Reading | Basis |
| --- | --- | --- |
| Configuration member | `custodian`: the custodian's host name or address, with an optional `:port`, port 7460 by default. `fstp-admin pair-custodian` writes it. No operator edits the file for it | Decided by Daniel on 2026-11-23 (one member) |
| Pairing, on the pilot | `fstp-admin pair-custodian <host>` issues the custodian's server certificate from the cell CA, writes the pairing file `<token_dir>/fstp-custodian.pair` (mode 0600), adds `custodian` to `fstp.json`, and issues one guard client certificate per `fstp-keyd` entry into `/etc/fstp/keyd-guard`. It then prints the two next steps | Decided by Daniel on 2026-11-23 (one pairing) |
| Pairing file | One JSON object: `version` (1), `port`, `ca` (the cell CA certificate, PEM), `cert` and `key` (the custodian's server certificate and key, PEM). It holds one private key, so it travels once, by `scp` or a USB stick, and the custodian deletes it after use. Its decoder is fuzzed (`custodian_pairing_decode`) | CLAUDE.md fuzz rule |
| Pairing, on the custodian | `fstp-admin custodian <file>` needs no `fstp.json`. It creates the `fstp-keyd` user if missing, the key volume `/var/lib/fstp-keyd-custodian`, a random passphrase in `/etc/fstp/keyd/custodian.passphrase`, the TLS files in `/etc/fstp/keyd-guard-server`, and the unit `fstp-keyd-custodian.service`. It starts the unit, deletes the pairing file and prints `done`. Run again with a new file, it replaces the TLS files and keeps the volume and its guards | Usability rule of 2026-11-21 |
| Back on the pilot | `fstp-admin setup` gains the step `custodian`. It renders the guard credentials into each `fstp-keyd` unit (`LoadCredential=` of `guard-ca.pem`, `guard-client.pem` and `guard-client.key`, and `FSTP_KEYD_GUARD`, `FSTP_KEYD_GUARD_ENTRY`), restarts the entries, and runs `fstp-keyd guard-check` for each one. The first check creates generation 1 of that entry's guard | ADR-004 record of lane `m10/guard-key` |
| No copying beyond the pairing | The pairing file is the one file that crosses between the hosts. The custodian's ClusterBackup escrow of ADR-012 (record of lane L16) keeps its own ceremony | Usability rule |
| Renewal | `renew` renews the guard client certificates with the others and restarts the `fstp-keyd` entries. The custodian's server certificate lives two years. `status` names `pair-custodian` again 30 days before its end | ADR-028 "Renewal" |
| Key copies | `backup-keys` passes the guard credentials to `fstp-keyd export`, which writes guarded copies (`"FGC1"`). It refuses before pairing, and names `pair-custodian`. The copy id stands at bytes 12 to 27 of the outer header, and `<entry>.fkx.id` holds it as before | ADR-004 record of lane `m10/guard-key` |
| Restore after host loss | On the new host: `setup`, `pair-custodian`, `fstp-admin custodian <file>` on the custodian, `setup` again, then the import of each copy as the runbook says. The custodian opens each outer seal | ADR-004 record of lane `m10/guard-key` |
| Status | `fstp-keyd guard-check <volume>` exits 0 when the custodian answers and no rotation is owed, 3 when a rotation is owed, 4 when the custodian does not answer, and 5 when no custodian is configured. `status` shows one line `Custodian` from the `cell` and `vault` entries. In production, an unpaired or unreachable custodian, or an owed rotation, becomes the next thing to do | ADR-028 "Status" |
| System page | The host status file gains `custodian` (`linked`, `unreachable`, `unpaired`, or `not_used` in direct mode) and `guard_owed` (a boolean). The next words `custodian` and `pair_custodian` join the closed list. The row "Key copies" turns red while the custodian is unreachable or a rotation is owed, since erasures then wait, and amber while it is unpaired. Who acts: the host admin | Record of lane L20, row "Key copies" |

Tests: `adr028_guard_pairing_file_round_trips`, `adr028_guard_pair_custodian_writes_one_file_and_the_member`, `adr028_guard_custodian_unit_carries_its_credentials`, `adr028_guard_config_takes_the_custodian_member`, `adr028_guard_keyd_units_carry_the_guard_credentials` and `adr028_guard_status_reads_guard_check` in `fstp-admin`; the custodian cases of `r_nf_02_host_status_round_trips` and `r_nf_02_host_status_refuses_bad_input` in `fstp-obs`; `adr028_guard_key_copy_row_shows_the_custodian` in `web/test/l20_system_page.test.ts`; and the fuzz target `custodian_pairing_decode`.

### Part 2, 2026-11-24: the custodian's copy and `restore-keys`

Written before the code, after Daniel's answers of 2026-11-24 (ADR-004, "Decided by Daniel on 2026-11-24"). Each row is interim, pending Daniel, unless it says otherwise.

| Topic | Reading | Basis |
| --- | --- | --- |
| No new step | Each `fstp-keyd` entry sends its fresh copy to the custodian by itself after each erasure. `backup-keys` stays for copies the operator keeps offline | Decided by Daniel on 2026-11-24 (Q-F018-4) |
| Restore the keys | `fstp-admin restore-keys <dir>` on the new host, after `setup` and the pairing. For each entry it takes `<dir>/<entry>.fkx`, or else fetches the custodian's copy (`fstp-keyd fetch-copy`). Amended on 2026-11-24 by part 3: it takes the newer live copy of the two. It takes the old host's passphrase from `<dir>/<entry>.passphrase` when present, and keeps the current one otherwise. It stops the services, moves each volume aside as `<volume>.before-restore-<time>`, never deletes it, imports the copy, and starts the entries again. Each line says `done` or names the entry and the fix. It ends with "Next: run fstp-admin restore" | Decided by Daniel on 2026-11-24 (Q-F018-5) |
| Release in `restore` | `fstp-admin restore`, after the databases are back and before the keystores, releases every held entry: the cell's with the newest live App epoch of the restored `c_` database, the vault's with the newest live Vault epoch of the `v_` database, every other with none. A release that refuses stops the restore with the entry named. The services stay stopped then | ADR-004 record of lane L16, rule 3 |
| Copy owed | `fstp-keyd guard-check` exits 6 while a fresh copy is owed to the custodian. `status` shows `custodian  linked, a fresh copy is owed (retried every ten minutes)` and names it as the next thing after the backups. The host status file gains `guard_copy_owed`, the next word `custodian_copy`, and the System page shows the key copy row amber with the host admin to act | Usability rule of 2026-11-21 |

Tests: `adr028_guard_restore_keys_takes_each_copy_from_the_directory_or_the_custodian` and `adr028_guard_status_names_an_owed_copy` in `fstp-admin`; the copy cases of `r_nf_02_host_status_round_trips` in `fstp-obs`; `adr028_guard_key_copy_row_shows_an_owed_copy` in `web/test/l20_system_page.test.ts`.

### Part 3, 2026-11-24: the passphrases beside the key copies

Decided by Daniel on 2026-11-24. Asked "Should backup-keys write the custody passphrases beside the key copies? It saves typing at restore-keys, but a stolen copy directory would then open by itself", he answered "yes". Nothing runs in production yet. Two people run a host, one of them non-technical, so the decision adds no step and no option. The rows below are the lane's reading of the decision, written before the code. They amend the rows "Passphrases" above.

| Topic | Reading | Basis |
| --- | --- | --- |
| What `backup-keys` writes | Beside the guarded copies, one file `<entry>.passphrase` for each guarded entry whose passphrase exists on the host: `cell`, `cell-keys`, `vault`, `witness` and `control`. Each holds the bytes of `/etc/fstp/keyd/<entry>.passphrase` unchanged. That is the name and the format `restore-keys` already reads | Decided by Daniel on 2026-11-24 |
| How it writes them | Mode 0600, each to a temporary file that is synced and renamed. The directory is created with mode 0700, or set to 0700 when it exists. A FAT or exFAT stick has no Unix modes, so its mount options decide there. The passphrases are written only after every copy succeeded. They are never printed and never logged. `fstp-admin` copies each one file to file with `std::io::copy`, which runs in the kernel on Linux. So no passphrase passes through a buffer of `fstp-admin` there, and no wiping type and no new dependency is needed. `restore-keys` puts the old passphrases in place the same way | R-NF-02; usability rule of 2026-11-21 |
| An empty directory | `backup-keys` refuses a directory that already holds a copy or a passphrase of any entry, before it stops anything. So no old passphrase is overwritten and no copy is half made | Usability rule of 2026-11-21 |
| Only beside guarded copies | The passphrases are written only when the custodian is paired and every copy written starts with `FGC1`. A development host without a custodian writes plain `FKX1` copies, which a passphrase alone opens. That directory would hold the roots for anyone who reads it, against I-80. So it gets no passphrases, and its output still says to keep the passphrases apart | I-80 |
| `restore-keys` | Unchanged. It reads `<dir>/<entry>.passphrase` for each entry. On a directory written by `backup-keys`, it finds every passphrase and asks for nothing | Q-F018-5 |
| What the operator reads | `backup-keys` ends with two sentences: the directory holds the copies and the passphrases that open them, and it belongs somewhere safe off this host, not with the custodian machine. `setup` no longer asks for a separate copy of the passphrases. `status` and the System page ask for `backup-keys` to a USB stick kept the same way | Usability rule of 2026-11-21 |
| No opt-out flag | `backup-keys` gains no `--no-passphrases`. An operator who wants the passphrases apart moves the `.passphrase` files off the stick, and puts them back before `restore-keys`. A flag would add a choice for the non-technical operator and would protect nobody by default | Lane reading under the usability rule of 2026-11-21, pending Daniel |

**What a thief of the directory still needs.** Residual risk accepted by Daniel on 2026-11-24, stated from the code of lane `m10/guard-key`.

The directory holds each entry's guarded copy and the passphrase of its inner seal. It also holds the sealed key files `cell-keys.sealed`, `witness-receipt.key`, `backup-app.key` and `backup-vault.key`, which open only through roots inside the copies. It does not open by itself. The outer seal of each copy needs the custodian. The custodian answers `open` only to a mutual TLS peer whose certificate comes from the paired cell CA and names that entry in its one CN. It answers only while the guard generation the copy names still lives (ADR-004 "Certificates" and "Opening"). So a thief of the directory alone holds no root. To open the copies they also need one of these:

1. A guard client key of the pilot (`/etc/fstp/keyd-guard/client-<entry>.key`) or the cell CA key, with a network path to the custodian's port 7460. Both keys are root-only files on the pilot. Root on the pilot already reads the passphrases and the live keys, so this path needs a pilot compromise.
2. The custodian machine's disk, or root on it. The disk holds the guards and the passphrase that seals them (Q-F018-2), so it opens the outer seal without the TLS link. Root there can also install a pairing file that trusts a CA of the thief's own.

What changes against the state before this decision, when the passphrases stayed on the pilot and in a password manager:

- The directory together with the custodian's disk now opens roots. The disk opens the outer seal of the directory's copies while their generations live. It also holds `held-<entry>.fgc`, the newest copy of each entry, sealed to the live guard. No command changes a passphrase, so even an old directory with today's disk opens today's live roots. Reading data also needs the data itself: the database backups in the object store, whose credentials are not in the directory, or the databases.
- That case breaks the confidentiality of live data. It never reopens an erasure. A held copy holds no destroyed key, and a copy older than the last erasure of its entry opens nowhere (I-81, TH-30).
- The case of Q-F018-2, an old custodian disk with a copy and a database backup of the same age, now needs three separate things stolen, not four. The copy and its passphrase are one directory.
- With the custodian intact and the pilot uncompromised, a lost directory opens nothing.

The operator output carries the one rule that follows: keep the directory off the pilot and away from the custodian machine.

Tests, written before the code: `adr028_f018_backup_keys_passphrases_round_trip_to_restore_keys`, `i80_adr028_f018_backup_keys_writes_no_passphrase_beside_an_unguarded_copy`, `adr028_f018_backup_keys_refuses_a_directory_that_holds_a_passphrase` and `adr028_f018_copy_keys_wording_names_the_passphrases` in `fstp-admin`.

**Two gaps of the restore path, closed.** Lead readings of 2026-11-24, pending Daniel, under his standing instruction of that day to take the recommended reading. Written before the code. They amend the row "Restore the keys" of part 2.

| Topic | Reading | Basis |
| --- | --- | --- |
| One entry list | `backup-keys` and `restore-keys` take their entries from one function: the four of `Entry::ALL`, and `control` while the route feed runs. So `backup-keys` now also exports `control`, which `restore-keys` already required. Before, a host whose `control` entry never had its guard replaced held no copy of it anywhere, and `restore-keys` stopped on it | Lead reading of 2026-11-24, pending Daniel |
| Which copy `restore-keys` takes | For each entry it reads the clear header of the copy in the directory, if any, and fetches the custodian's held copy, if any. The custodian serves a held copy only while its guard generation lives, and only for the newest one (ADR-004 "The custodian's copy"). So the held copy always opens. `restore-keys` takes it, unless the directory's copy names the same generation and was made at the same time or later. A directory copy of an older generation is sealed to a destroyed guard. One of a higher generation does not belong to this custodian's live guard, for example after a new custodian was paired. Neither is ever taken while the custodian holds a copy | I-81; lead reading of 2026-11-24, pending Daniel |
| Without a held copy | The custodian holds none for an entry whose guard was never replaced, or while a fresh copy is owed. `restore-keys` then takes the directory's copy. If its guard is destroyed, the custodian refuses to open it, `fstp-keyd import` writes nothing, and `restore-keys` stops with the entry named. No copy of a destroyed guard opens (I-81) | I-81 |
| What it says | One plain line per entry names the copy it took and why: from the directory, as new as the custodian's or with none there; or from the second custodian, newer than the directory's or with none there | Usability rule of 2026-11-21 |
| The header decoder | `fstp-admin` reads the 36-byte clear header of a guarded copy: magic `FGC1`, version 1, KEM 1, the entry code, a generation of at least 1, the copy id and the creation time. It refuses anything else. It is fuzzed (`guarded_copy_header_decode`) | CLAUDE.md fuzz rule |
| The guide | The step "delete that entry's `.fkx` and run it again" is gone. `restore-keys` makes that choice itself | Usability rule of 2026-11-21 |

Tests, written before the code: `adr028_f018_backup_keys_and_restore_keys_agree_on_the_entries`, `i81_adr028_f018_restore_keys_takes_the_newer_live_copy`, `i81_adr028_f018_restore_keys_never_takes_a_stick_copy_of_a_destroyed_guard` and `adr028_f018_guarded_copy_header_decodes_and_refuses` in `fstp-admin`, and the fuzz target `guarded_copy_header_decode`.

## Record of lane `m10/backup-health`, 2026-11-24: backup health and the restore drill

Written before the code. Daniel decided on 2026-11-24 that backup is mission critical (ADR-012, record of lane m10/backup-health). Two operators run the pilot, so each fact shows in `fstp-admin status` and on the System page in plain words, and each step is one command. Every row is interim, pending Daniel, unless it says otherwise.

| Topic | Reading | Basis |
| --- | --- | --- |
| New command | `fstp-admin drill`: the restore drill of ADR-012 (record of lane m10/backup-health). It prints one line per step, `done` or the fix, and ends with the restore duration. It needs backups configured and a base backup of each cluster. Exit 0 when it passed, 1 when a step failed, 4 without backups | Decided by Daniel on 2026-11-24 (2) |
| New timer | `setup` creates `fstp-admin-drill` beside `fstp-admin-backup`, with the same `m.timer` call: monthly, on the first day at 04:30 local time, after the backup at 02:30 and the renewal at 03:30 | Decided by Daniel on 2026-11-24 (2) |
| Status lines | `wal archive` per cluster: the last segment saved, or `FAILING` or `LATE` with the time. `restore drill`: when the last one passed and its duration, or `FAILED` with the step, or `never run` | Usability rule of 2026-11-21 |
| Next words | `wal_archive` comes before `backup`, since a base backup restores only with the archived WAL from its start. `restore_drill` comes right after `backup`, when no drill passed in 35 days or the last one failed. Each joins the closed list of the host status file, the reply and the page | ADR-028 "Status" |
| Host status members | Five new members of `fstp_obs::host_status`: `wal_archive` (`ok`, `late`, `failing` or `unknown`), `last_wal_archived` (the older of the two clusters' last archived segments, Unix seconds or `null`), `last_drill_passed` (Unix seconds or `null`), `drill_step` (`none`, `space`, `restore`, `recovery`, `database`, `keystore` or `cleanup`) and `drill_seconds` (the duration of the last passed drill, or `null`). The version stays 1, as in the record of lane L26. So `fstp-admin` and `fstp-cell` ship together, as PR #66 noted: a cell of the old grammar reads the new file as unreadable | Record of lane L20, row "Members" |
| Reply | `tenant.system` carries the five facts in `host`, the two times as instants | R-NF-02 |
| Page rows | Two new rows under "Backups and certificates". "Backup of recent changes": red while the archive fails, amber while it is late, green with the age of the last saved change, not known when the host cannot read it, and green "starts with backups" without backups. "Restore test": red when the last drill failed, with the step in plain words; amber when none passed in 35 days; green with its date and duration. Who acts: the host admin. The page names the command to tell them | Usability rule of 2026-11-21 |
| Check-only commands | `fstp-cell check-keystore <port>` and `fstp-vault check-keystore <port>`, run as each service's user with its own configuration, the port replaced. They never write (ADR-012 record of lane m10/backup-health, row "Check: keystore") | ADR-028 "No service library in `fstp-admin`" |

Tests: `adr028_bh_status_names_the_wal_archive_and_the_drill` and `adr028_bh_backup_health_reaches_the_host_status_file` in `fstp-admin`; the new cases of `r_nf_02_host_status_round_trips` and `r_nf_02_host_status_refuses_bad_input` in `fstp-obs`; `adr028_l20_host_status_read_states` in `fstp-cell`; `r_nf_02_system_reply_holds_no_free_text` in `fstp-access`; `adr028_bh_archive_and_drill_rows` in `web/test/l20_system_page.test.ts`.

## Record of lane m10/backup-format, 2026-11-24: backup copies, retention and the writer key

Written before the code. Daniel decided on 2026-11-24 that backups go to every configured object store and that retention comes from `fstp.json` (ADR-012 record of lane m10/backup-format). The member names and defaults are this lane's, interim, pending Daniel.

| Topic | Reading | Basis |
| --- | --- | --- |
| Further stores | `backup.copies`: a list of one or two further object stores, each with `endpoint`, `region`, `bucket`, and optionally `port` (443), `access_key_file` and `secret_key_file`. Copy `n` from 1 takes its key files from `<etc>/s3-<n>-access-key-id` and `<etc>/s3-<n>-secret-access-key` by default. Without `copies`, the one store of `backup` is the only one, as before | ADR-012 "Copies and the second provider" |
| Agent configuration | `setup` writes `object_stores`, the list of every store in order, into `backup-<cluster>.json`, and copies each store's key files into the agent's credentials directory, store `n` as `s3-<n>-access-key-id` and `s3-<n>-secret-access-key`. The cell's and the vault's keystore snapshots keep the first store only | ADR-012 record of lane m10/backup-format |
| Writer key | `setup` runs `fstp-backup init-keys`, which now also writes `cluster-backup-writer.key`. When a key file exists without a writer key, `setup` runs `fstp-backup upgrade-keys` and then a base backup at once. Both key files are `root:postgres`, mode 0640 | F-043; F-044 |
| Retention | `backup.keep_days` (1 to 3650) and `backup.keep_min` (1 to 1000). Decided by Daniel on 2026-11-25 (accepted as built): 35 days and at least 5 base backups by default. `setup` writes them into `backup-<cluster>.json` as `retention`, so the nightly `fstp-admin backup` prunes after each base backup. A value out of range names the member | ADR-012 record of lane m10/backup-format, row "Retention values" |

Tests: `adr028_backup_takes_further_stores_as_copies` and `adr028_backup_retention_has_defaults_and_ranges` in `fstp_admin::config`, and `adr012_backup_config_names_every_store` in `fstp_admin::render`.

## Record of lane `m10/backup-pitr`, 2026-11-24: restore to a time

Written before the code. Daniel decided on 2026-11-24 that backup is mission critical and asked for point-in-time restore. The backup side is in ADR-012 (record of lane `m10/backup-pitr`). Each row is interim, pending Daniel, unless it says otherwise. The row "Backups" above is amended.

| Topic | Reading | Basis |
| --- | --- | --- |
| Command | `fstp-admin restore --to <time>`, with `<time>` exactly like `2026-11-24T10:00:00Z`, in UTC. `fstp-admin restore` with no argument restores to the newest point, as before | Decided by Daniel on 2026-11-24 |
| Refusals | A time in the future, a time not after the oldest base backup of either database, and any other spelling are refused with exit status 2. The message names the format, or the oldest time that works | Usability rule of 2026-11-21 |
| Warning | Before it changes anything, `restore --to` prints the window that will be lost, from the target to now. It says that the cell and the vault will refuse to start while the witness holds receipts for that window, and that tenant admins see nothing of it yet. It asks the operator to type `yes`. Any other answer stops it with nothing changed | I-24; ADR-012 record of lane `m10/backup-pitr` |
| Both or neither | Both databases are restored and checked in fresh directories first. Only then are both swapped in. When one fails, both fresh directories are removed, the live databases stay as they were, and the services start again | Decided by Daniel on 2026-11-24 |
| Start | After the swap, each database starts and finishes its recovery. `fstp-admin` waits for the promotion, then resets the recovery settings. The key steps of the record of lane L27 and of lane `m10/guard-key` follow unchanged | ADR-012 |
| Fresh backup | Once the services have started, or failed to, `restore` takes a base backup of both databases | Decided by Daniel on 2026-11-24 |
| Archive ends first | When the archive holds no change after the target, `restore --to` says the newest point is that same state and suggests `fstp-admin restore` | ADR-012 record of lane `m10/backup-pitr` |
| Time parser | `fstp_admin::pitr::parse_time`, in-house, fuzzed as `restore_time_parse` in the fuzz project of `fstp-admin` | CLAUDE.md fuzz rule |

Tests, written before the code: `adr012_pitr_time_*` and `adr028_pitr_restore_takes_an_optional_target` in `fstp-admin`.

## Record of lane `m10/witness-copy`, 2026-11-24: copies of the witness store

Written before the code. Daniel decided on 2026-11-24 that the local witness store is copied to the backup object stores and rebuilt from them after a loss (ADR-012, record of lane m10/witness-copy). The operator side is below. Each row is interim, pending Daniel, unless it says otherwise.

| Topic | Reading | Basis |
| --- | --- | --- |
| No new ceremony | `setup` with `backup` creates the timer and runs the first copy at once. The operator types nothing new | Usability rule of 2026-11-21 |
| Command | `fstp-admin witness-copy`: one run of `fstp-backup witness-archive <state>/witness` with the application cluster's backup configuration, as root. It prints one line, `done` or the fix, and records the run for `status`. Exit 0 when the store is copied, 1 when the run failed, 4 without backups. The timer runs it, and an operator may run it to see an error | ADR-012 record of lane m10/witness-copy |
| New timer | `fstp-admin-witness-copy`, every minute (`*-*-* *:*:00`), with no random delay and an accuracy of one second. `Manager::timer` takes the random delay as a parameter, 300 seconds for the other timers as before. Direct mode has no timers, so there the copy runs only when a command runs it | Item 1 of the ADR-012 record |
| Copies of another host | When the object store holds witness copies that this host did not write, `witness-copy` says so and names `fstp-admin restore` as the fix | ADR-012 record, row "Copies this host did not write" |
| Restore | `fstp-admin restore` stops the witness too. Before the databases, it rebuilds the witness store from the copies and checks it with `fstp-witness check-store`, one `done` line each. A store that differs from its copies stops the restore with nothing changed and the services started again. The line names the store and says to move it aside when this host is new (ADR-012 open question 1) | Item 2 of the ADR-012 record |
| Status line | `witness copy`: when the store was last fully copied, or `FAILING` with the minutes since the failure, or `LATE` with the minutes since the last copy, or `never run` | Usability rule of 2026-11-21 |
| Next word | `witness_copy` comes right after `wal_archive`, before `backup`. Its text names `fstp-admin witness-copy` to see the error | ADR-028 "Status" |
| Host status members | Two new members of `fstp_obs::host_status`: `witness_copy` (`ok`, `late`, `failing` or `unknown`, the words of `wal_archive`) and `last_witness_copied` (Unix seconds or `null`). The version stays 1, as in the record of lane `m10/backup-health` | Record of lane L20, row "Members" |
| Reply and page | `tenant.system` carries both in `host`. A new row "Copy of the audit witness" under "Backups and certificates": red while it fails, amber while it is late, green with the age of the last copy, not known when the host cannot read it, and green "starts with backups" without backups. Who acts: the host admin | Usability rule of 2026-11-21 |
| Drill | `fstp-admin drill` gains a last step, `witness`: one `done` line when the copies load and match the live store, else `FAILED` with the step in plain words | Item 4 of the ADR-012 record |
| Check-only command | `fstp-witness check-store <dir>`, run as the witness user: it loads every file of the store in `<dir>` as the witness does at start and exits 0, or 1 when a file does not load. It writes nothing and reaches no key | ADR-028 "No service library in `fstp-admin`" |

Tests: `adr028_wc_status_names_the_witness_copy`, `adr028_wc_witness_copy_reaches_the_host_status_file` and `adr028_wc_copy_timer_runs_every_minute` in `fstp-admin`; the new cases of `r_nf_02_host_status_round_trips` and `r_nf_02_host_status_refuses_bad_input` in `fstp-obs`; `adr028_l20_host_status_read_states` in `fstp-cell`; `adr028_wc_witness_copy_row` in `web/test/l20_system_page.test.ts`.

Lead answers of 2026-11-24 for this lane, interim pending Daniel (ADR-012, record of lane m10/witness-copy). After a host loss, `restore-keys` leaves the marker `<state>/admin/host-loss-restore`. The next `restore` then moves a witness store that differs from its copies aside as `<store>.before-restore-<time>`, with one `done` line, and rebuilds it, so the host-loss flow has no manual step. Without the marker, a diverged store still stops the restore. The operator guide says that bucket lifecycle rules must keep the `<cluster>/witness/` prefix.

## Record of lane `m10/backup-followups`, 2026-11-24: snapshots to every store, the custodian's key copy, TLS after a restore

Written before the code. Daniel decided on 2026-11-24 that backup is mission critical (ADR-012, record of lane m10/backup-followups). Each row is interim, pending Daniel, unless it says otherwise. The rows "Agent configuration" of the record of lane m10/backup-format and "Turned on with backups" of the record of lane L27 are amended.

| Topic | Reading | Basis |
| --- | --- | --- |
| Snapshots to every store | With `backup.copies`, `setup` writes `object_stores`, the list of every store in order, into `cell.json` and `vault.json`, and copies each copy's key files into the cell's and the vault's credentials directories as `s3-<n>-access-key-id` and `s3-<n>-secret-access-key`. With one store, both files keep `object_store` as before | Q25 |
| Snapshot key upgrade | When the cell's or the vault's credentials directory holds a version 1 snapshot key file, `setup` restarts that service. The service upgrades the file at its start and takes a fresh snapshot a minute later. `fstp-admin` reads only the file's 22-byte magic. It still reaches no custody | ADR-012 record of lane m10/backup-followups, row "Upgrade" |
| The custodian's key copy | `setup` runs `fstp-backup publish-key` for each cluster after `init-keys` or `upgrade-keys`, and whenever the agent's `key-published` file does not hold the SHA-256 of `cluster-backup.key`. `fstp-admin backup` runs it too while that holds. A failure is reported and does not fail the backup | ADR-012 record of lane m10/backup-followups, row "Publishing" |
| Status | While a cluster's key copy is owed, `status` shows `custodian  ..., the backup key copy for the custodian is owed (fstp-admin backup sends it)`, and the host status file sets `guard_copy_owed` with the next word `custodian_copy`, as for an owed copy of a key entry. No new member, so the System page needs no change | ADR-028 record of lane `m10/guard-key`, part 2 |
| TLS after a restore | After both restores succeed and before the swap, `restore` puts the live `tls` files of each cluster into its restored directory. When the live server certificate needs a new issue, it issues one from the database CA, records the new key, and writes the service configurations again, as `renew` does. The step is its own function, before any PostgreSQL start on a restored directory | ADR-012 record of lane m10/backup-followups, row "TLS files after a restore" |
| TLS in the drill | The drill puts the live `tls` files into its scratch copy before it starts the throwaway server, so the keystore checks meet the server key they pin | ADR-012 record of lane m10/backup-followups, row "TLS files in the drill" |

Tests, written before the code: `adr012_bf_status_names_an_owed_custodian_key_copy`, `adr012_bf_restore_puts_the_live_tls_files_in_place`, `adr012_bf_setup_restarts_a_service_with_a_version_1_snapshot_key` and `adr012_bf_snapshot_config_names_every_store` in `fstp-admin`, and the end-to-end test `crates/fstp-celltest/tests/adr012_backup_health_e2e.rs` with a renewed server certificate before the drill.

Added after the code, 2026-11-24 (ADR-012 record of lane m10/backup-followups, part "Found after the code"). Interim, pending Daniel.

| Topic | Reading | Basis |
| --- | --- | --- |
| Restart after archiving is turned on | When `setup` restarts a database cluster to turn archiving on, it then stops and starts the vault, the cell and the edge, in start order. Before, the cell kept a dead database connection and every keystore snapshot and erasure step 5 failed until its next start | I-81 |
| Snapshot step in `status` | A failed keystore snapshot line ends with `(step: <word>)`, the step the service recorded in its status file | R-NF-02 |

## Decision of 2026-12-21: the drill's counts on the System page

Daniel decided on 2026-12-21 that the restore drill reports lost windows and possible deletions without failing, and that the System page shows both counts (ADR-012, item 3 of "Decisions of 2026-12-21").

| Topic | Reading | Basis |
| --- | --- | --- |
| Drill status file | A pass writes `v2 <last try> <last pass> <step> <seconds> <lost> <doubt>`, the counts of both chains added together. A `v1` file still reads, with the counts unknown | ADR-012 item 3 |
| Host status members | `drill_lost_windows` and `drill_possible_deletions`: a count from 0 to 999,999,999, or `null` when no drill with counts passed. Both are required, as for the members earlier lanes added. A file written before them is unreadable until the next `fstp-admin report`, at most 15 minutes later | R-NF-02; ADR-028 record of lane L20 |
| Reply | `tenant.system` carries both counts in `host`, as nullable integers | R-NF-02 |
| Page row | The "Restore test" row stays green after a pass. A second sentence says the last passed test found no gaps in the restored audit log, or gives both counts and points to the audit log findings on the same page. A late or failed drill keeps that sentence, since the counts are those of the last pass. With unknown counts it reads as before | Usability rule of 2026-11-21 |

## Decision of 2026-12-21: new backup keys in one command

Daniel decided on 2026-12-21 that one `fstp-admin` command makes new backup keys after a deliberate change, with no restore fallback (ADR-012, item 6 of "Decisions of 2026-12-21").

| Topic | Reading | Basis |
| --- | --- | --- |
| New command | `fstp-admin rekey-backup <cluster>`, with `app` or `vault`. Any other word is a usage error. It needs `"backup"` in the configuration and an existing key file | ADR-012 item 6 |
| Steps | The old key files move into `retired-<UTC time>` beside them. Then `init-keys`, the ownership of setup, a base backup and the custodian's key copy. Each step prints one `done` line. The host status file is written after it, whether it succeeded or not | ADR-028 "Status" |
| Last words | The folder of the old keys and how long to keep it, and that a second custodian needs a new escrow | Usability rule of 2026-11-21 |
| Next words | A changed backup key in `status`, and a backup refused for it, now name `fstp-admin rekey-backup` as the way on | ADR-012 record of lane m10/key-pin-reason |
