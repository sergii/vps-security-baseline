terraform {
  required_version = "= 1.13.11"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "= 1.71.0"
    }
  }
}

# Syntactically valid dummy token only; both endpoints are unreachable loopback.
provider "hcloud" {
  token            = "0000000000000000000000000000000000000000000000000000000000000000"
  endpoint         = "http://127.0.0.1:9/v1"
  endpoint_hetzner = "http://127.0.0.1:9/v1"
}
