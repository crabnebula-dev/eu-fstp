# Copy to envs/<your env>.tfvars and fill in. Nothing here is secret: the
# Hetzner token, the Object Storage key and the state passphrase come from
# the environment (infra/README.md, "Credentials").

stage          = "staging"
domain         = "fstp.example.eu"
sender_domain  = "example.eu"
mail_smarthost = "[smtp.example.eu]:587"

main = {
  name        = "fstp-staging-main"
  server_type = "cpx22"
  location    = "hel1"
}

# Use a different location from the main server.
custodian = {
  name        = "fstp-staging-custodian"
  server_type = "cpx02"
  location    = "fsn1"
}

# One login account per person: account name = Hetzner SSH key name.
admins = {
  alice = "alice-laptop"
}

s3_endpoint        = "nbg1.your-objectstorage.com"
s3_region          = "nbg1"
backup_bucket      = "example-fstp-backup"
backup_cold_bucket = "example-fstp-backup-cold"
