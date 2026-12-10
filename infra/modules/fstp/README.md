# fstp module

Hetzner resources for one FSTP deployment. Inputs are described in [`variables.tf`](variables.tf) and outputs in [`outputs.tf`](outputs.tf). How to run it is in [`infra/README.md`](../../README.md).

## What it manages

| File | Resources |
| --- | --- |
| `servers.tf` | The main server and the second custodian, each with an IPv4 and an IPv6 primary IP. Delete and rebuild protection is on, `auto_delete` is off, and the servers and primary IPs have `prevent_destroy` |
| `firewall.tf` | One firewall attached to both servers. It opens 22 to `ssh_source_ips`, and opens 80, 443 and ICMP. TCP 7460 is open only to the main server's IPv4 |
| `buckets.tf` | The two backup buckets with versioning: the hot one, and the cold one with object lock turned on and no default retention yet. Both buckets have `prevent_destroy` |
| `cloud-init/` | Host preparation for a server built from scratch |

The firewall, its attachment and the bucket versioning settings have no `prevent_destroy`.

Changes to `image`, `ssh_keys`, `user_data` and `public_net` are ignored on a running server. Editing cloud-init never rebuilds a host.

## What it leaves alone

- Releases, `fstp-admin setup`, keys, key custody and databases.
- DNS records. The `dns_records` output prints the records to set.
- Bucket contents, the cold bucket's object lock retention, and lifecycle rules. `fstp-backup` prunes its own backups, and the `<cluster>/witness/` prefix must never expire.

## cloud-init

`main.yaml` installs PostgreSQL 16 from PGDG, after checking the key fingerprint, and creates no default cluster. It sets up Postfix as a loopback-only null client that relays to `mail_smarthost`. It adds an SMTPS listener on 127.0.0.1:465 under the name `relay.fstp.internal`, whose certificate is signed by a private CA. The CA certificate is written to `/etc/fstp/mail-ca/ca.pem` and the CA key is deleted. It also installs the certbot deploy hook, the sshd settings and ufw. `custodian.yaml` sets up sshd and ufw, and opens 7460 to the main server only. On both servers it creates one login account per entry of `admins`. Each account gets that person's Hetzner SSH key and passwordless sudo, and has no password. Root cannot log in over SSH. Ubuntu's unattended security updates start at 06:30 UTC on the main server and 06:45 UTC on the custodian. A service restart that such an update triggers happens then. A long upgrade can overlap the other host's start.

Limits:

- Changes made by hand on a live host are not in these files until someone copies them in.
- The Postfix SASL file (`/etc/postfix/sasl/smtpd.conf`) is a reconstruction. Compare it with the live main server before you build from it.
- Because the CA key is deleted, a new relay certificate means a new CA and a new `mail.ca_file`.
