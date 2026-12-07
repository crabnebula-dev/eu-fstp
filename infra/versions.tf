# OpenTofu settings (README.md).
#
# Versions are pinned here and, with hashes, in .terraform.lock.hcl. A
# change to either needs a review.

terraform {
  required_version = "~> 1.13.0"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.71.0"
    }
    minio = {
      source  = "aminueza/minio"
      version = "~> 3.48.0"
    }
  }

  # The bucket, key, region and endpoint of each environment's state are
  # in envs/<env>.s3.tfbackend, given to `tofu init -backend-config=`.
  # The state lives in its own versioned bucket, never in a backup bucket.
  # Locking uses a lock object beside the state (S3 conditional writes).
  # Credentials come from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in
  # the operator's environment, never from a file.
  backend "s3" {
    use_path_style              = true
    use_lockfile                = true
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    skip_s3_checksum            = true
  }

  # Client-side encryption of the state and of saved plans. The bucket
  # only ever holds ciphertext. The passphrase comes from 1Password through
  # TF_VAR_state_passphrase. enforced refuses to read or write plaintext.
  encryption {
    key_provider "pbkdf2" "passphrase" {
      passphrase = var.state_passphrase
    }

    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.passphrase
    }

    state {
      method   = method.aes_gcm.state
      enforced = true
    }

    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}
