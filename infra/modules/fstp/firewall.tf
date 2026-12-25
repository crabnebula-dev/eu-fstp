resource "hcloud_firewall" "this" {
  name = coalesce(var.firewall_name, "${var.name_prefix}-${var.stage}")

  # SSH
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = var.ssh_source_ips
  }

  # HTTP, for certbot standalone renewals
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "80"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  # HTTPS, fstp-edge
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  rule {
    direction  = "in"
    protocol   = "icmp"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  # fstp-keyd guard on the custodian, mutual TLS, from the main server only
  rule {
    description = "fstp custodian"
    direction   = "in"
    protocol    = "tcp"
    port        = "7460"
    source_ips  = ["${hcloud_primary_ip.main_v4.ip_address}/32"]
  }
}

resource "hcloud_firewall_attachment" "this" {
  firewall_id = hcloud_firewall.this.id
  server_ids  = [hcloud_server.main.id, hcloud_server.custodian.id]
}
