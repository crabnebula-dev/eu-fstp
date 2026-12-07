output "main_ipv4" {
  description = "A record for <domain> and id.<domain>; also the source the Google relay allows."
  value       = hcloud_primary_ip.main_v4.ip_address
}

output "main_ipv6" {
  description = "AAAA record for <domain> and id.<domain>, once fstp-edge listens on IPv6."
  value       = hcloud_primary_ip.main_v6.ip_address
}

output "custodian_ipv4" {
  description = "Address the main server's custodian client connects to on TCP 7460."
  value       = hcloud_primary_ip.custodian_v4.ip_address
}

output "custodian_ipv6" {
  description = "The custodian's IPv6 network. Not used by fstp today."
  value       = hcloud_primary_ip.custodian_v6.ip_address
}

output "dns_records" {
  description = "A records to set by hand at the DNS provider."
  value = {
    (var.domain)       = hcloud_primary_ip.main_v4.ip_address
    "id.${var.domain}" = hcloud_primary_ip.main_v4.ip_address
  }
}
