# Inputs of one fstp deployment on Hetzner: a main server, a second
# custodian, one firewall and two backup buckets. Every value is public or
# an identifier. No secret is an input.

variable "name_prefix" {
  description = "Prefix of the names OpenTofu gives (primary IPs, a default firewall name)."
  type        = string
  default     = "fstp"
}

variable "stage" {
  description = "Label for this deployment, for example pilot or staging. Used in labels and default names."
  type        = string
}

variable "domain" {
  description = "Public name of the cell. The identity origin is id.<domain>."
  type        = string
}

variable "sender_domain" {
  description = "Domain of the proof mail sender address."
  type        = string
}

variable "mail_smarthost" {
  description = "Upstream relay the local Postfix hands proof mail to, as Postfix's relayhost, for example [smtp-relay.gmail.com]:587. It must accept the main server's IPv4 address."
  type        = string
}

variable "image" {
  description = "Image for a server built from scratch. Ignored for imported servers."
  type        = string
  default     = "ubuntu-26.04"
}

variable "admins" {
  description = "Login accounts on a server built from scratch: account name to the name of that person's Hetzner SSH key. Each account gets its key and passwordless sudo; root cannot log in over SSH. Every key named here must exist in the Hetzner project, because each plan reads it, imported servers included."
  type        = map(string)

  # Root SSH and passwords are off, so without an admin nobody can log in.
  validation {
    condition     = length(var.admins) > 0
    error_message = "admins needs at least one account."
  }

  # A Debian user name that useradd accepts without --badname.
  validation {
    condition     = alltrue([for name in keys(var.admins) : can(regex("^[a-z][a-z0-9_-]{0,31}$", name))])
    error_message = "Each admins account name must start with a-z and use only a-z, 0-9, _ and -, at most 32 characters."
  }

  # A name that is already a system or service account would change that
  # account instead of creating a person's login.
  validation {
    condition = alltrue([for name in keys(var.admins) : !contains([
      "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
      "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
      "nobody", "messagebus", "syslog", "sshd", "ubuntu", "postgres",
      "postfix", "polkitd", "landscape", "pollinate", "tcpdump", "uuidd",
      "dnsmasq", "usbmux", "tss",
    ], name) && !startswith(name, "systemd-") && !startswith(name, "fstp")])
    error_message = "An admins account name is reserved: a system account, systemd-*, or fstp*."
  }

  validation {
    condition     = alltrue([for key in values(var.admins) : trimspace(key) != ""])
    error_message = "Each admins entry needs the name of a Hetzner SSH key."
  }
}

variable "main" {
  description = "The main server: cell, vault, witness, edge, PostgreSQL. A wrong server_type plans an in-place resize; a wrong location plans a replacement, which prevent_destroy refuses."
  type = object({
    name        = string
    server_type = string
    location    = string
  })
}

variable "custodian" {
  description = "The second custodian: one fstp-keyd guard on TCP 7460 (ADR-028). Use a different location from the main server."
  type = object({
    name        = string
    server_type = string
    location    = string
  })
}

variable "firewall_name" {
  description = "Name of the Hetzner firewall. Defaults to <name_prefix>-<stage>."
  type        = string
  default     = null
}

variable "ssh_source_ips" {
  description = "Sources allowed to reach TCP 22."
  type        = list(string)
  default     = ["0.0.0.0/0", "::/0"]
}

variable "backup_bucket" {
  description = "Versioned bucket for base backups, WAL and keystore snapshots (ADR-012)."
  type        = string
}

variable "backup_cold_bucket" {
  description = "Bucket with object lock for the second copy (ADR-012)."
  type        = string
}
