# Values of one environment come from envs/<env>.tfvars. See
# envs/example.tfvars for the full list. No secret is a variable, except
# the state passphrase, which only ever comes from the environment.

variable "state_passphrase" {
  description = "Passphrase of the state encryption, at least 16 characters. Set TF_VAR_state_passphrase from 1Password."
  type        = string
  sensitive   = true
}

variable "s3_endpoint" {
  description = "Host of the Object Storage S3 API that holds the backup buckets, for example nbg1.your-objectstorage.com."
  type        = string
}

variable "s3_region" {
  description = "Region name of that endpoint, for example nbg1."
  type        = string
}

variable "stage" {
  type = string
}

variable "domain" {
  type = string
}

variable "sender_domain" {
  type = string
}

variable "mail_smarthost" {
  type = string
}

variable "main" {
  type = object({
    name        = string
    server_type = string
    location    = string
  })
}

variable "custodian" {
  type = object({
    name        = string
    server_type = string
    location    = string
  })
}

variable "firewall_name" {
  type    = string
  default = null
}

variable "ssh_source_ips" {
  type    = list(string)
  default = ["0.0.0.0/0", "::/0"]
}

variable "admins" {
  type    = map(string)
  default = {}
}

variable "backup_bucket" {
  type = string
}

variable "backup_cold_bucket" {
  type = string
}
