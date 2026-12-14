# Initial linux_amd64 release checksum from upstream v1.71.0.
# CI verifies registry installation with this lock in readonly mode.
provider "registry.opentofu.org/hetznercloud/hcloud" {
  version     = "1.71.0"
  constraints = "1.71.0"
  hashes = [
    "zh:97c98b829ecea2c4904f1fcd558b3c36dc1cc9b129a579467caa05dcdbd22f00",
  ]
}
