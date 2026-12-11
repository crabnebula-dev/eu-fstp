# The CrabNebula pilot, live since 2026-12-02. Not secret.

stage          = "pilot"
domain         = "fstp.crabnebula.dev"
sender_domain  = "crabnebula.dev"
mail_smarthost = "[smtp-relay.gmail.com]:587"

main = {
  name        = "ubuntu-4gb-hel1-1"
  server_type = "cpx22"
  location    = "hel1"
}

custodian = {
  name        = "ubuntu-1gb-fsn1-1"
  server_type = "cpx02"
  location    = "fsn1"
}

firewall_name = "SSH, HTTP, HTTPS, ICMP, FSTP"

s3_endpoint        = "nbg1.your-objectstorage.com"
s3_region          = "nbg1"
backup_bucket      = "cn-fstp-postgres-backup"
backup_cold_bucket = "cn-fstp-postgres-backup-cold"

admins = {
  david = "david"
  ben   = "bk@bk-manjarotemp"
}
