locals {
  targets = {
    hardened     = "10.91.1.0/24"
    noncompliant = "10.91.2.0/24"
  }
  ownership = {
    owner      = "vps-security-baseline-lab"
    run_id     = var.run_id
    created_at = lower(replace(replace(var.lease.created_at, "-", ""), ":", ""))
    expires_at = lower(replace(replace(var.lease.expires_at, "-", ""), ":", ""))
  }
  bootstrap = {
    disable_root          = true
    ssh_pwauth            = false
    allow_public_ssh_keys = false
    ssh_deletekeys        = true
    users                 = [
      {
        name                = "lab-admin"
        shell               = "/bin/bash"
        lock_passwd         = true
        sudo                = ["ALL=(ALL) NOPASSWD:ALL"]
        ssh_authorized_keys = [var.public_keys.admin]
      },
      {
        name                = "audit"
        shell               = "/bin/bash"
        lock_passwd         = true
        sudo                = []
        ssh_authorized_keys = [var.public_keys.audit]
      }
    ]
  }
}

resource "hcloud_network" "target" {
  for_each = local.targets

  name     = "vps-lab-${var.run_id}-${each.key}"
  ip_range = each.value
  labels   = local.ownership
}

resource "hcloud_network_subnet" "target" {
  for_each = local.targets

  network_id   = hcloud_network.target[each.key].id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = each.value
}

# No inbound public rules. This does not filter Hetzner private networks.
resource "hcloud_firewall" "guard" {
  for_each = local.targets

  name   = "vps-lab-${var.run_id}-${each.key}"
  labels = local.ownership
}

resource "hcloud_server" "target" {
  for_each = local.targets

  name         = "vps-lab-${var.run_id}-${each.key}"
  image        = var.image_id
  server_type  = "cx23"
  location     = "hel1"
  backups      = false
  labels       = merge(local.ownership, { variant = each.key })
  firewall_ids = [hcloud_firewall.guard[each.key].id]
  user_data    = "#cloud-config\n${yamlencode(local.bootstrap)}"

  public_net {
    ipv4_enabled = false
    ipv6_enabled = false
  }

  network {
    subnet_id = hcloud_network_subnet.target[each.key].id
    alias_ips = []
  }
}
