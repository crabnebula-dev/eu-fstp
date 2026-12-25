output "main_ipv4" {
  value = module.fstp.main_ipv4
}

output "main_ipv6" {
  value = module.fstp.main_ipv6
}

output "custodian_ipv4" {
  value = module.fstp.custodian_ipv4
}

output "custodian_ipv6" {
  value = module.fstp.custodian_ipv6
}

output "dns_records" {
  description = "A records to set by hand at the DNS provider."
  value       = module.fstp.dns_records
}
