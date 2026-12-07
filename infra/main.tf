# One fstp deployment. The descriptions of the inputs are in
# modules/fstp/variables.tf.

module "fstp" {
  source = "./modules/fstp"

  stage              = var.stage
  domain             = var.domain
  sender_domain      = var.sender_domain
  mail_smarthost     = var.mail_smarthost
  main               = var.main
  custodian          = var.custodian
  firewall_name      = var.firewall_name
  ssh_source_ips     = var.ssh_source_ips
  admins             = var.admins
  backup_bucket      = var.backup_bucket
  backup_cold_bucket = var.backup_cold_bucket
}
