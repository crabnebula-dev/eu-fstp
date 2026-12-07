# The two servers of an fstp deployment: main and second custodian. Both hold key material that exists nowhere else
# in this form (ADR-004, ADR-028), so OpenTofu must never replace or
# delete them:
#   - prevent_destroy makes any plan that would replace or delete fail;
#   - delete_protection and rebuild_protection make Hetzner refuse a
#     delete or rebuild from any client, the console included;
#   - every argument whose change forces a new server and that cannot be
#     read back after an import is in ignore_changes.
# image, ssh_keys and user_data therefore only matter when a server is
# built from scratch, for example a fresh staging copy.

# One login account per entry of var.admins, with that person's key.
# Hetzner itself would only give the keys to root.
data "hcloud_ssh_key" "admin" {
  for_each = var.admins
  name     = each.value
}

locals {
  admin_users = [for user, key in data.hcloud_ssh_key.admin : {
    name                = user
    groups              = ["sudo"]
    sudo                = "ALL=(ALL) NOPASSWD:ALL"
    shell               = "/bin/bash"
    lock_passwd         = true
    ssh_authorized_keys = [key.public_key]
  }]
}

resource "hcloud_server" "main" {
  name        = var.main.name
  server_type = var.main.server_type
  location    = var.main.location
  image       = var.image
  ssh_keys    = values(var.admins)

  user_data = templatefile("${path.module}/cloud-init/main.yaml", {
    domain         = var.domain
    sender_domain  = var.sender_domain
    mail_smarthost = var.mail_smarthost
    admin_users    = local.admin_users
  })

  delete_protection  = true
  rebuild_protection = true

  labels = {
    service = "fstp"
    role    = "main"
    stage   = var.stage
  }

  public_net {
    ipv4_enabled = true
    ipv4         = hcloud_primary_ip.main_v4.id
    ipv6_enabled = true
    ipv6         = hcloud_primary_ip.main_v6.id
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [image, ssh_keys, user_data, public_net]
  }
}

resource "hcloud_server" "custodian" {
  name        = var.custodian.name
  server_type = var.custodian.server_type
  location    = var.custodian.location
  image       = var.image
  ssh_keys    = values(var.admins)

  user_data = templatefile("${path.module}/cloud-init/custodian.yaml", {
    main_ipv4   = hcloud_primary_ip.main_v4.ip_address
    admin_users = local.admin_users
  })

  delete_protection  = true
  rebuild_protection = true

  labels = {
    service = "fstp"
    role    = "custodian"
    stage   = var.stage
  }

  public_net {
    ipv4_enabled = true
    ipv4         = hcloud_primary_ip.custodian_v4.id
    ipv6_enabled = true
    ipv6         = hcloud_primary_ip.custodian_v6.id
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [image, ssh_keys, user_data, public_net]
  }
}

# The addresses outlive their servers: DNS, the Google relay's IP
# allowlist and the custodian's 7460 rule all name them. auto_delete is
# off, so a lost server does not take its address with it.

resource "hcloud_primary_ip" "main_v4" {
  name              = "${var.name_prefix}-${var.stage}-main-v4"
  type              = "ipv4"
  location          = var.main.location
  auto_delete       = false
  delete_protection = true

  labels = {
    service = "fstp"
    role    = "main"
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [name, location, assignee_id, assignee_type]
  }
}

resource "hcloud_primary_ip" "main_v6" {
  name              = "${var.name_prefix}-${var.stage}-main-v6"
  type              = "ipv6"
  location          = var.main.location
  auto_delete       = false
  delete_protection = true

  labels = {
    service = "fstp"
    role    = "main"
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [name, location, assignee_id, assignee_type]
  }
}

resource "hcloud_primary_ip" "custodian_v4" {
  name              = "${var.name_prefix}-${var.stage}-custodian-v4"
  type              = "ipv4"
  location          = var.custodian.location
  auto_delete       = false
  delete_protection = true

  labels = {
    service = "fstp"
    role    = "custodian"
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [name, location, assignee_id, assignee_type]
  }
}

resource "hcloud_primary_ip" "custodian_v6" {
  name              = "${var.name_prefix}-${var.stage}-custodian-v6"
  type              = "ipv6"
  location          = var.custodian.location
  auto_delete       = false
  delete_protection = true

  labels = {
    service = "fstp"
    role    = "custodian"
  }

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [name, location, assignee_id, assignee_type]
  }
}
