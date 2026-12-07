resource "hcloud_server" "main" {
  name        = var.main.name
  server_type = var.main.server_type
  location    = var.main.location
  image       = var.image
  ssh_keys    = var.ssh_key_names

  user_data = templatefile("${path.module}/cloud-init/main.yaml", {
    domain         = var.domain
    sender_domain  = var.sender_domain
    mail_smarthost = var.mail_smarthost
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
  ssh_keys    = var.ssh_key_names

  user_data = templatefile("${path.module}/cloud-init/custodian.yaml", {
    main_ipv4 = hcloud_primary_ip.main_v4.ip_address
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
