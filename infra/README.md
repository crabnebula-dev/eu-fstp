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

- **check**, on pull requests and deployment-branch pushes that change infrastructure files or this workflow, and on manual runs: `fmt`, `validate`, the module tests in `tests/` and the tests of `ci/plan-guard.sh`. It uses no secret.
- **plan**: After check passes, plan runs for qualifying deployment-branch pushes and manual runs on that branch. It makes a plan in the `pilot-infra-plan` environment. The plan and its digest go to the run summary. Then `ci/plan-guard.sh` reads the plan JSON through a pipe and decides whether the plan may be applied. The job fails if it may not.
- **apply**, only when the plan has changes and the guard allowed them. It runs in the `pilot-infra` environment. The pilot-infra environment requires a reviewer before apply. After approval the job plans again, runs the guard again, and applies only if the digest matches the plan in the run summary.

The guard checks the document version, planned values and resource and output actions. It refuses input that is not one OpenTofu plan document. It then sorts every change of the plan:

- A plan without changes is allowed.
- While applies are off, every plan with changes is refused, so apply never starts. That covers resource creates and updates, imports and output changes. Enable applies for one run with the `allow_changes` input of a manual run, or for every run with the repository variable `INFRA_ALLOW_CHANGES` set to `true`.
- With applies on, creates, updates, imports and output changes are allowed.
- CI refuses resource deletion, replacement and removal from state. It also refuses unsupported action sequences on resources and outputs. A resource removed from the code is a deletion, which `prevent_destroy` does not cover. Make such a change by hand, and give the reason in the pull request. Don't use `-target`, `-replace` or `state rm` on a server without a written reason either.

The pilot servers were adopted, not built by OpenTofu. A change in a plan on the deployment branch can be drift between the code and a live host, and the fix may belong in the code. Leave `INFRA_ALLOW_CHANGES` unset until the plans on the deployment branch report no changes. Check that a deployment waits for approval before enabling applies. After that, a reviewer still approves each apply.

Pilot deployments share one concurrency group. A newer queued deployment can replace an older one. Check-only runs use separate groups.

Each environment holds four secrets:

| Secret | `pilot-infra-plan` | `pilot-infra` |
| --- | --- | --- |
| Hetzner token | `HCLOUD_TOKEN_READ` (read-only) | `HCLOUD_TOKEN_WRITE` (read and write) |
| Object Storage key | `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | the same |
| State passphrase | `TOFU_STATE_PASSPHRASE` | the same |

Only the Hetzner token differs: the plan job holds the same Object Storage key as the apply job. Both environments allow deployments from the deployment branch only.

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
4. Write the relay password. Setup refuses to start without it. On first setup, create a root-owned mode-0600 password file without overwriting an existing file. On retry, check the existing file's ownership, permissions and contents before reusing it for SASL and setup. This command generates the secret in a private temporary file and installs it only if the destination is absent. It fails if generation fails or the destination exists, including as a directory:

   ```sh
   sudo sh -eu -c '
     f=/etc/fstp/mail.password
     t=$(mktemp /etc/fstp/.mail.password.XXXXXX)
     trap "rm -f $t" EXIT
     openssl rand -hex 32 > "$t"
     ln -T -- "$t" "$f"
   '
   ```

   On retry, `sudo stat -c '%U:%G %a' /etc/fstp/mail.password` must print `root:root 600`, and the file must hold one line of 64 hex digits.
5. Add the relay account `cell` with that password: `sudo sh -c 'saslpasswd2 -p -c -u <domain> cell < /etc/fstp/mail.password'`, then `sudo systemctl reload postfix`.
6. Install the release before you write `/etc/fstp/fstp.json`. Without that file, the installer only places the release. With it, the installer also runs setup.

   ```sh
   curl -fsSL -o install.sh https://raw.githubusercontent.com/crabnebula-dev/eu-fstp/refs/heads/main/install.sh && sudo sh install.sh
   ```

   To choose a version or install by hand, see [`docs/guide/upgrades.md`](../docs/guide/upgrades.md#install-on-a-host).
7. Write the production configuration to `/etc/fstp/fstp.json`, including the domain and operator email. Set `mail.relay` to `relay.fstp.internal`, `mail.username` to `cell`, `mail.address` to `127.0.0.1:465` and `mail.ca_file` to `/etc/fstp/mail-ca/ca.pem`. Set `mail.sender` to the approved sender address at the configured `sender_domain`. Set `tls.cert` and `tls.key` to the certificate's `fullchain.pem` and `privkey.pem` paths from step 2. Then run `sudo fstp-admin setup`. Setup asks no questions when the file exists. Without `mail.address`, the cell resolves the relay name and refuses its loopback address.
8. Pair the second custodian, following part 2a of the production guide. After a loss, restore keys and data from backup (ADR-012).

A new custodian starts from `modules/fstp/cloud-init/custodian.yaml`, with the same accounts. Install the release there with the same `install.sh` command. It places both `fstp-keyd` and `fstp-admin`. The installer then suggests `fstp-admin setup`, which is for the main server only. On the custodian, run `sudo fstp-admin custodian <pair file>` instead, with the file from part 2a of the production guide.

## Upgrade the hosts

Follow [`docs/guide/upgrades.md`](../docs/guide/upgrades.md). Upgrade the main server first, then the second custodian. OpenTofu plays no part in it.
