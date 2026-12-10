# Tests of modules/fstp with mocked providers. They need no credentials
# and read no state. Run them from infra/ after `tofu init -backend=false`
# with `tofu test`.

mock_provider "hcloud" {
  # Distinct public keys make swaps in the rendered accounts visible.
  mock_data "hcloud_ssh_key" {
    defaults = {
      public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnusedDefaultKey"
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

override_data {
  target = data.hcloud_ssh_key.admin["admin_a"]
  values = {
    public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyA"
  }
}

override_data {
  target = data.hcloud_ssh_key.admin["admin_b"]
  values = {
    public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyB"
  }
}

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
    admin_a = "test-key-a"
    admin_b = "test-key-b"
  }
}

# Every admin gets an account with their own key, passwordless sudo and a
# locked password, on both servers, and no other account is rendered.
run "admins_get_accounts_on_both_servers" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  assert {
    condition = alltrue([for s in [hcloud_server.main, hcloud_server.custodian] :
      jsonencode(yamldecode(s.user_data).users) == jsonencode([
        {
          name                = "admin_a"
          groups              = ["sudo"]
          sudo                = "ALL=(ALL) NOPASSWD:ALL"
          shell               = "/bin/bash"
          lock_passwd         = true
          ssh_authorized_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyA"]
        },
        {
          name                = "admin_b"
          groups              = ["sudo"]
          sudo                = "ALL=(ALL) NOPASSWD:ALL"
          shell               = "/bin/bash"
          lock_passwd         = true
          ssh_authorized_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyB"]
        },
      ])
    ])
    error_message = "Both servers must create exactly the admin accounts, each with its own key, sudo and a locked password."
  }
  assert {
    condition = (data.hcloud_ssh_key.admin["admin_a"].name == "test-key-a"
    && data.hcloud_ssh_key.admin["admin_b"].name == "test-key-b")
    error_message = "Each admin must look up their own Hetzner key by name."
  }
}

# Under ssh.socket activation ssh.service can be inactive during first
# boot. A plain `systemctl reload ssh` then fails and stops runcmd.
run "reload_active_ssh_in_both_templates" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  assert {
    condition = alltrue([for s in [hcloud_server.main, hcloud_server.custodian] :
      contains(yamldecode(s.user_data).runcmd, "systemctl try-reload-or-restart ssh")
    ])
    error_message = "runcmd must reload sshd only if it runs."
  }
  assert {
    condition = alltrue([for s in [hcloud_server.main, hcloud_server.custodian] :
      !anytrue(flatten([for e in yamldecode(s.user_data).runcmd :
        # A shell entry is checked line by line, outside shell comments.
        # A list entry is one command with its arguments.
        try(
          [for l in split("\n", e) : can(regex("^[^#]*\\bsystemctl\\s+reload\\s+sshd?(\\.service)?\\b", l))],
          [can(regex("^[^#]*\\bsystemctl\\s+reload\\s+sshd?(\\.service)?\\b", join(" ", e)))],
        )
      ]))
    ])
    error_message = "runcmd must not run a plain systemctl reload ssh."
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
    admins = { postgres = "test-key-a" }
  }

  expect_failures = [var.admins]
}

run "root_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { root = "test-key-a" }
  }

  expect_failures = [var.admins]
}

run "invalid_account_name_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { "Invalid Admin" = "test-key-a" }
  }

  expect_failures = [var.admins]
}

run "empty_key_name_is_refused" {
  command = plan

  module {
    source = "./modules/fstp"
  }

  variables {
    admins = { admin_a = "" }
  }

  expect_failures = [var.admins]
}
