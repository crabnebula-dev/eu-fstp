# infra

OpenTofu for the Hetzner resources of an FSTP deployment: the main server, the second custodian, their primary IPs, the firewall and the two backup buckets. The resources live in the module [`modules/fstp`](modules/fstp/README.md). Each deployment has a pair of files in `envs/`: `<env>.tfvars` holds its values and `<env>.s3.tfbackend` holds its state bucket. Neither file is secret.

OpenTofu does not install releases and does not run `fstp-admin`. Keys, custody, databases and DNS stay with the operator. See [`docs/guide/claude-connector-production.md`](../docs/guide/claude-connector-production.md).

## Credentials

Nothing secret is stored in the repository or in the state. Export these in the shell that runs `tofu`:

| Variable | Value |
| --- | --- |
| `HCLOUD_TOKEN` | Hetzner Cloud API token for the project. A read-only token is enough for `plan` |
| `MINIO_USER`, `MINIO_PASSWORD` | Object Storage access key and secret, read by the minio provider |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | The same key a second time, because the S3 state backend only reads these names |
| `TF_VAR_state_passphrase` | State encryption passphrase, at least 16 characters |

For example, with the 1Password CLI and a file of `op://` references kept outside the repository:

```sh
op run --env-file ~/.config/fstp/tofu.env -- tofu plan -var-file=envs/pilot.tfvars
```

## Plan a change

Run these in `infra/`, and name the environment in both commands:

```sh
tofu init -reconfigure -backend-config=envs/pilot.s3.tfbackend
tofu fmt -check -recursive
tofu validate
tofu plan -var-file=envs/pilot.tfvars
```

Open a pull request with the change, and paste the plan summary into it if you ran one.

## How CI applies it

[`.github/workflows/infra.yml`](../.github/workflows/infra.yml) runs three jobs:

- **check**, on every pull request: `fmt` and `validate`. It uses no secret.
- **plan**, on each push to `main`: a plan in the `pilot-infra-plan` environment with a read-only token. The plan and its digest go to the run summary.
- **apply**, only when the plan has changes: it runs in the `pilot-infra` environment, which needs a required reviewer. It plans again, then applies only if the digest matches the plan the reviewer approved.

CI refuses any plan that deletes or replaces a resource. That includes a resource removed from the code, which `prevent_destroy` does not cover. Make such a change by hand, and give the reason in the pull request. Don't use `-target`, `-replace` or `state rm` on a server without a written reason either.

Each environment holds four secrets:

| Secret | `pilot-infra-plan` | `pilot-infra` |
| --- | --- | --- |
| Hetzner token | `HCLOUD_TOKEN_READ` (read-only) | `HCLOUD_TOKEN_WRITE` (read and write) |
| Object Storage key | `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | the same |
| State passphrase | `TOFU_STATE_PASSPHRASE` | the same |

Both environments allow deployments from `main` only.

`.terraform.lock.hcl` holds provider hashes for `darwin_arm64`, `linux_amd64` and `linux_arm64`, and CI reads it with `-lockfile=readonly`. After you change a provider constraint, regenerate it:

```sh
tofu providers lock -platform=darwin_arm64 -platform=linux_amd64 -platform=linux_arm64
```

To update OpenTofu in CI, set `TOFU_VERSION` in `infra.yml` and set `TOFU_SHA256` to the `linux_amd64.tar.gz` line of that release's `tofu_<version>_SHA256SUMS` file.

## Add an environment

1. Create a state bucket by hand, versioned and without object lock: `mc mb --with-versioning <alias>/<bucket>`. The state cannot manage the bucket it is stored in.
2. Copy `envs/example.tfvars` and `envs/example.s3.tfbackend` to `envs/<env>.*` and fill them in.
3. Generate a state passphrase and keep it in the password manager.
4. Run `tofu init -reconfigure -backend-config=envs/<env>.s3.tfbackend`, then `tofu plan -var-file=envs/<env>.tfvars -out <env>.tfplan`. On an empty account the plan creates both servers, their IPs, the firewall and both buckets. Read the plan, then run `tofu apply <env>.tfplan`.
5. Prepare the hosts by hand, as described in [Build a server from scratch](#build-a-server-from-scratch).

To use the module from another repository, call it by git tag: `source = "git::https://github.com/crabnebula-dev/eu-fstp.git//infra/modules/fstp?ref=<tag>"`. Copy the root `.tf` files from this folder as a template.

## Adopt servers that already exist

Add an `imports.tf` file with `import` blocks. Take the ids from `hcloud server list`, `hcloud primary-ip list` and `hcloud firewall list`. Then plan to a file:

```sh
tofu plan -var-file=envs/<env>.tfvars -out import.tfplan
```

The plan may contain only those imports, plus in-place updates to labels, `delete_protection`, `rebuild_protection` and `auto_delete`. If it shows a replacement, a deletion, a `server_type` or `location` change, or a firewall rule that drops 7460, stop. Change the `.tf` files to match the live resource and plan again. Once the plan is clean, run `tofu apply import.tfplan`. Then delete `imports.tf` in the next change.

## Build a server from scratch

Use this for a new environment or after losing a host. A new main server starts from `modules/fstp/cloud-init/main.yaml`. Each person in `admins` logs in with their own account and key, and uses `sudo`. Root cannot log in over SSH, and passwords are off. Then do these steps by hand, in order:

1. Point `<domain>` and `id.<domain>` at the new IPv4 address. `tofu output dns_records` prints the A records. Leave AAAA out until `fstp-edge` listens on IPv6.
2. Get the certificate: `sudo certbot certonly --standalone --key-type ecdsa -d <domain> -d id.<domain>`. Cloud-init installs a deploy hook that passes renewed certificates to the services.
3. Make sure the upstream mail relay accepts the new IPv4 address.
4. Write the relay password, readable by root only. Setup refuses to start without it: `sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/fstp/mail.password'`.
5. Add the relay account `cell` with that password: `sudo sh -c 'saslpasswd2 -p -c -u <domain> cell < /etc/fstp/mail.password'`, then `sudo systemctl reload postfix`.
6. Install a release and run `sudo fstp-admin setup`, following the production guide. In `/etc/fstp/fstp.json`, set `mail.relay` to `relay.fstp.internal`, `mail.username` to `cell`, `mail.address` to `127.0.0.1:465` and `mail.ca_file` to `/etc/fstp/mail-ca/ca.pem`. Without `mail.address`, the cell resolves the relay name and refuses its loopback address.
7. Pair the second custodian, following part 2a of the production guide. After a loss, restore keys and data from backup (ADR-012).

A new custodian starts from `modules/fstp/cloud-init/custodian.yaml`, with the same accounts. It then needs the `fstp-keyd` binary and pairing, both done by hand.
