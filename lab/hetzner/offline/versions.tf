terraform {
  required_version = "= 1.13.11"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "= 1.71.0"
    }
  }
}

# Deliberately unusable for real provisioning. No live root exists yet.
provider "hcloud" {
  token            = "offline-fixture-not-a-real-token"
  endpoint         = "http://127.0.0.1:9/v1"
  endpoint_hetzner = "http://127.0.0.1:9/v1"
}
