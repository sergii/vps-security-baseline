mock_provider "hcloud" {}

# The SDK represents IDs as strings; consumers need numeric values.
# Give each instance a distinct, realistic synthetic ID.
override_resource {
  target = hcloud_network.target["hardened"]
  values = {
    id = "101"
  }
}

override_resource {
  target = hcloud_network.target["noncompliant"]
  values = {
    id = "102"
  }
}

override_resource {
  target = hcloud_firewall.guard["hardened"]
  values = {
    id = "201"
  }
}

override_resource {
  target = hcloud_firewall.guard["noncompliant"]
  values = {
    id = "202"
  }
}

override_resource {
  target = hcloud_network_subnet.target["hardened"]
  values = {
    id = "101-10.91.1.0/24"
  }
}

override_resource {
  target = hcloud_network_subnet.target["noncompliant"]
  values = {
    id = "102-10.91.2.0/24"
  }
}

variables {
  run_id   = "mock-run"
  image_id = "123456"
  lease = {
    created_at = "2026-12-14T12:00:00Z"
    expires_at = "2026-12-14T13:00:00Z"
  }
  public_keys = {
    admin = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    audit = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
  }
}

run "private_pair" {
  command = plan

  assert {
    condition     = length(hcloud_server.target) == 2 && length(hcloud_network.target) == 2 && length(hcloud_network_subnet.target) == 2 && length(hcloud_firewall.guard) == 2
    error_message = "Exactly two servers, networks, subnets and guards are required."
  }

  assert {
    condition     = alltrue([for s in hcloud_server.target : s.image == var.image_id && s.server_type == "cx23" && s.location == "hel1" && !s.backups])
    error_message = "Both servers must share the same explicit image and bounded configuration."
  }

  assert {
    condition     = alltrue([for s in hcloud_server.target : length(s.public_net) == 1 && alltrue([for n in s.public_net : !n.ipv4_enabled && !n.ipv6_enabled])])
    error_message = "Public IPv4 and IPv6 must be disabled."
  }

  assert {
    condition     = hcloud_network.target["hardened"].ip_range == "10.91.1.0/24" && hcloud_network.target["noncompliant"].ip_range == "10.91.2.0/24"
    error_message = "Each target must have its own non-overlapping private network."
  }

  assert {
    condition     = alltrue([for k, s in hcloud_server.target : s.labels.owner == "vps-security-baseline-lab" && s.labels.run_id == var.run_id && s.labels.expires_at == "20261214t130000z" && s.labels.variant == k && length(s.network) == 1])
    error_message = "Every target needs ownership, run, expiry, variant and one private attachment."
  }

  assert {
    condition     = alltrue([for k, s in hcloud_server.target : toset(s.firewall_ids) == toset([tonumber(hcloud_firewall.guard[k].id)]) && alltrue([for n in s.network : n.subnet_id == hcloud_network_subnet.target[k].id])])
    error_message = "Each server must be attached to its own guard and subnet."
  }

  assert {
    condition     = alltrue([for f in hcloud_firewall.guard : length(f.rule) == 0 && f.labels.run_id == var.run_id])
    error_message = "Both independent public guards must have no allow rules."
  }

  assert {
    condition     = alltrue([for s in hcloud_server.target : s.user_data == "#cloud-config\n${yamlencode(local.bootstrap)}"]) && local.bootstrap.disable_root && !local.bootstrap.ssh_pwauth && !local.bootstrap.allow_public_ssh_keys && length(local.bootstrap.users[1].sudo) == 0
    error_message = "Identical bootstrap, separate identities, no password login or audit sudo."
  }
}

run "reject_image_alias" {
  command = plan

  variables {
    image_id = "ubuntu-24.04"
  }

  expect_failures = [var.image_id]
}

run "reject_invalid_run_id" {
  command = plan

  variables {
    run_id = "unsafe/path"
  }

  expect_failures = [var.run_id]
}

run "reject_invalid_expiry" {
  command = plan

  variables {
    lease = {
      created_at = "2026-12-14T12:00:00Z"
      expires_at = "never"
    }
  }

  expect_failures = [var.lease]
}

run "reject_overlong_ttl" {
  command = plan

  variables {
    lease = {
      created_at = "2026-12-14T12:00:00Z"
      expires_at = "2026-12-14T14:00:01Z"
    }
  }

  expect_failures = [var.lease]
}

run "reject_nonpositive_ttl" {
  command = plan

  variables {
    lease = {
      created_at = "2026-12-14T12:00:00Z"
      expires_at = "2026-12-14T12:00:00Z"
    }
  }

  expect_failures = [var.lease]
}

run "reject_shared_key" {
  command = plan

  variables {
    public_keys = {
      admin = "ssh-ed25519 AAAA"
      audit = "ssh-ed25519 AAAA"
    }
  }

  expect_failures = [var.public_keys]
}
