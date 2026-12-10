# Tests of modules/fstp with mocked providers. They need no credentials
# and read no state. Run them from infra/ after `tofu init -backend=false`
# with `tofu test`.

mock_provider "hcloud" {
  mock_data "hcloud_ssh_key" {
    defaults = {
      public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForTestsOnly"
    }
  }
  # Hetzner ids are numbers. The mocked ids must parse as one.
  mock_resource "hcloud_primary_ip" {
    defaults = {
      id         = "11"
      ip_address = "192.0.2.10"
    }
  }
  mock_resource "hcloud_server" {
    defaults = {
      id = "12"
    }
  }
  mock_resource "hcloud_firewall" {
    defaults = {
      id = "13"
    }
  }
}

mock_provider "minio" {}

variables {
  stage              = "test"
  domain             = "fstp.example.eu"
  sender_domain      = "example.eu"
  mail_smarthost     = "[smtp.example.eu]:587"
  backup_bucket      = "example-fstp-backup"
  backup_cold_bucket = "example-fstp-backup-cold"
  main = {
    name        = "fstp-test-main"
    server_type = "cpx22"
    location    = "hel1"
  }
  custodian = {
    name        = "fstp-test-custodian"
    server_type = "cpx02"
    location    = "fsn1"
  }
  admins = {
    alice = "alice-laptop"
    bob_2 = "bob"
  }
}

# Every admin gets an account with its key, on both servers.
run "admins_get_accounts_on_both_servers" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  assert {
    condition     = length(local.admin_users) == 2
    error_message = "Each entry of admins must become one account."
  }
  assert {
    condition     = strcontains(hcloud_server.main.user_data, "\"name\":\"alice\"") && strcontains(hcloud_server.custodian.user_data, "\"name\":\"bob_2\"")
    error_message = "Both servers must create the admin accounts."
  }
}

# Under ssh.socket activation ssh.service can be inactive during first
# boot. A plain `systemctl reload ssh` then fails and stops runcmd.
run "ssh_reload_cannot_stop_runcmd" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  assert {
    condition     = !strcontains(hcloud_server.main.user_data, "systemctl reload ssh") && !strcontains(hcloud_server.custodian.user_data, "systemctl reload ssh")
    error_message = "cloud-init must not run a plain systemctl reload ssh."
  }
  assert {
    condition     = strcontains(hcloud_server.main.user_data, "systemctl try-reload-or-restart ssh") && strcontains(hcloud_server.custodian.user_data, "systemctl try-reload-or-restart ssh")
    error_message = "cloud-init must reload sshd only if it runs."
  }
}

# No admin means a host nobody can log in to: root SSH and passwords are off.
run "empty_admins_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = {}
  }

  expect_failures = [var.admins]
}

run "reserved_account_name_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { postgres = "alice-laptop" }
  }

  expect_failures = [var.admins]
}

run "root_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { root = "alice-laptop" }
  }

  expect_failures = [var.admins]
}

run "invalid_account_name_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { "Alice Smith" = "alice-laptop" }
  }

  expect_failures = [var.admins]
}

run "empty_key_name_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { alice = "" }
  }

  expect_failures = [var.admins]
}
