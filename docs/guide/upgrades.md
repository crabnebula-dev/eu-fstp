# Upgrading a host

Schedule a service outage for the upgrade. Download the release on the
host, then run `fstp-admin` to install it.

## How a release is made

1. Run full CI for the release commit and wait for success. Full CI is
   the `ci` workflow with the `full` input checked.
2. A maintainer tags that commit, for example `v0.2.0-pilot.3`, and pushes
   the tag.
3. The `release` workflow (`.github/workflows/release.yml`) starts. The
   workflow checks integration-branch ancestry and full CI. It then builds the
   tarball `fstp-<version>-x86_64-linux.tar.gz`, the CycloneDX SBOM and
   `SHA256SUMS` in a job with a read-only token. A second job, which
   builds nothing, checks those files against `SHA256SUMS` and publishes
   them as a GitHub pre-release. The release stays a draft until every
   file is uploaded. Its description gives the commands below with the
   version and the download links filled in.

A manual run of `release` builds the same files from any ref without
publishing them. Use it to check that a commit packs.

## How to upgrade a host

Open the release page and copy the commands from its description. Run
them as one command chain in an empty directory on the host. Extraction
and installation run only if the tarball checksum matches. They look
like this:

```sh
curl -fLO https://github.com/crabnebula-dev/eu-fstp/releases/download/v0.2.0-pilot.3/fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz &&
  curl -fLO https://github.com/crabnebula-dev/eu-fstp/releases/download/v0.2.0-pilot.3/SHA256SUMS &&
  awk '$2 == "fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz"' SHA256SUMS | sha256sum -c - &&
  tar -xzf fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz fstp-v0.2.0-pilot.3/bin/fstp-admin &&
  sudo ./fstp-v0.2.0-pilot.3/bin/fstp-admin upgrade fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz --sums SHA256SUMS
```

Use the admin from the release you are installing so it can verify
shutdown before switching.

`--sums` reads the line of `SHA256SUMS` that names the tarball, so keep
the published file name. `--sha256 <hex>` takes the digest written out.
Any version installs, older or newer.

Before anything stops, `fstp-admin` checks the tarball and refuses one
with a link, a special file, or a missing binary or share directory. It
also refuses a binary or share path that is a plain file instead of a
link, and a `/opt/fstp/current` that dangles or leads outside
`/opt/fstp/releases`. Then it:

1. takes `fstp-admin backup` when the configuration has a `backup`
   section, since migrations only run forward;
2. pauses the `fstp-admin-*` timers, which run the linked binary;
3. stops the services and points `/opt/fstp/current` at the new release;
4. runs the new release's `fstp-admin setup`, which applies new
   migrations and starts everything;
5. runs `fstp-admin status`, and starts the timers again.

After the stop, the driver checks the long-running units it discovers
and accepts inactive or failed units. If it cannot list or query them,
it switches nothing. It then writes the restore point to `upgrades.log`
and synchronizes it to disk. If that write fails, it stops before
switching, with the services stopped: fix the disk, start them again
with `sudo fstp-admin setup`, remove the marker described below, and
retry.

`fstp-admin status` shows the live release.

Each migration commits together with its ledger row, or changes nothing.
A release refuses a database whose ledger lists a migration it does not
ship, so its code never opens a newer database.

If the switch or setup fails, or the host was healthy before and is not
after:

- When the new release ships no new migration, the host switches back to
  the previous release by itself and runs that release's setup.
- When it ships new migrations, it stays on the new release, since its
  migrations may have run. Fix forward with a newer release, or go back
  to the time the services stopped, which it prints:

  ```sh
  sudo fstp-admin restore --to 2026-12-02T19:21:05Z
  sudo fstp-admin rollback v0.2.0-pilot.2
  ```

`/var/lib/fstp/admin/upgrades.log` keeps one line per step, with that
time. If switching back fails too, it says the services may be stopped
and names the `fstp-admin rollback` to run.

An upgrade that is killed half way, for example by a power cut, leaves
`/opt/fstp/upgrade-from`, which names the release it started from. An
upgrade that fails after the stop begins keeps that marker too, unless
it switched back and the previous release's setup passed. While the
marker remains, `fstp-admin upgrade` refuses with a non-zero status and
changes nothing. Recover by hand:

1. Check the live release with `fstp-admin releases` and the services
   with `fstp-admin status`.
2. In `upgrades.log`, read the lines after the last `upgrade-begin`. An
   `upgrade-start` line there gives the restore point, the time the
   services stopped. Without one, no setup ran.
3. As needed, run `sudo fstp-admin restore --to <that time>` and
   `sudo fstp-admin rollback <version>`.
4. Remove the marker, then upgrade again:

   ```sh
   sudo rm /opt/fstp/upgrade-from
   ```

`fstp-admin rollback` leaves the marker in place.

## Other commands

```text
fstp-admin releases                            the installed releases; the live one is marked
sudo fstp-admin rollback <version>             switch back to an installed release, no backup
```

The host keeps the five most recently installed releases, and always
the live and the previous one, under `/opt/fstp/releases/<version>/`.
The binaries in `/usr/local/bin` and `/usr/share/fstp` are links into
`/opt/fstp/current`.

## The second custodian

The custodian's machine has no configuration file and one unit,
`fstp-keyd-custodian`. Upgrade it after the main host with the same
commands from the release description.

There, "setup" restarts the unit and "status" checks that it runs. A
failure switches back to the previous release.

## Install on a host

On a host without `fstp-admin`, run from an account with sudo:

```sh
curl -fsSL -o install.sh https://raw.githubusercontent.com/crabnebula-dev/eu-fstp/refs/heads/main/install.sh && sudo sh install.sh
```

By default, `install.sh` takes the first release the GitHub releases API returns. Choose a
specific release with `sudo sh install.sh v0.2.0-pilot.3`. It downloads the tarball and
`SHA256SUMS`, checks the tarball, and runs the release's own
`fstp-admin upgrade` on it. The script runs only once the download succeeded, and you can read it first. It also works for
later upgrades and on the second custodian's machine.

It finds releases by the repository id `1432522352`, since a renamed or
deleted repository's name can pass to someone else. For a fork, run it
with `sudo FSTP_REPOSITORY_ID=<id> sh install.sh` or
`sudo FSTP_REPOSITORY=<owner>/<name> sh install.sh`. Set them after `sudo`, which
drops the caller's environment.
`FSTP_GITHUB_API` and `FSTP_GITHUB` replace `https://api.github.com`
and `https://github.com`, for a mirror or a test; they are trusted as
given.

The release description gives the same steps by hand, as one command
chain, in an empty directory:

```sh
curl -fLO https://github.com/crabnebula-dev/eu-fstp/releases/download/v0.2.0-pilot.3/fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz &&
  curl -fLO https://github.com/crabnebula-dev/eu-fstp/releases/download/v0.2.0-pilot.3/SHA256SUMS &&
  awk '$2 == "fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz"' SHA256SUMS | sha256sum -c - &&
  tar -xzf fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz fstp-v0.2.0-pilot.3/bin/fstp-admin &&
  sudo ./fstp-v0.2.0-pilot.3/bin/fstp-admin upgrade fstp-v0.2.0-pilot.3-x86_64-linux.tar.gz --sums SHA256SUMS
```

On a new host without a configuration file, the installer places the
release. Run `sudo fstp-admin setup` next to configure the host.

On an existing host, keep the configuration and state in place. Move any
plain FSTP binaries and share directory aside. If backups are configured,
keep the saved `fstp-backup` in a root-owned directory that the PostgreSQL
service can traverse. Link it at the configured binary path and verify that
the service user can execute it. Run the installer again. The staged admin checks
status, takes the configured backup and stops the services before setup.

## What to protect

`SHA256SUMS` comes from the same release as the tarball. It proves the
download is whole, not who made it. Anyone who can publish a release, or
change `install.sh` on `main`, can offer an upgrade, and an admin who
installs it runs that code as root.
Check that the release page is the one you expect before you download.

Keep these settings on the repository:

- a tag ruleset on `v*` that only maintainers may create, update or
  delete;
- branch protection on `main` that requires `ci` and a review;
- the workflow token's default permission set to read, so only
  `release.yml` asks for write;
- immutable releases turned on, so a published release's files cannot be
  replaced.
