locals {
  targets = {
    hardened     = "10.91.1.0/24"
    noncompliant = "10.91.2.0/24"
  }
  ownership = {
    owner      = "vps-security-baseline-lab"
    run_id     = var.run_id
    expires_at = var.expires_at
  }
}

# The two variants are isolated from each other by separate networks.
# No public interface, route, gateway, or provisioner is created in C1a.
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

resource "hcloud_server" "target" {
  for_each = local.targets

  name        = "vps-lab-${var.run_id}-${each.key}"
  image       = var.image_id
  server_type = "cx23"
  location    = "hel1"
  backups     = false
  labels      = merge(local.ownership, { variant = each.key })

  public_net {
    ipv4_enabled = false
    ipv6_enabled = false
  }

  network {
    subnet_id = hcloud_network_subnet.target[each.key].id
    alias_ips = []
  }
}
