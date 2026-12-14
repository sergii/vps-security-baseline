# Offline-only infrastructure model

Run `bash scripts/phase-c-offline.sh` on Linux amd64 with Ruby, cloud-init and OpenSSH tools. Public package downloads are required; no cloud API or credentials. Exact OpenTofu binary checksum and committed provider lock are checked. Both API endpoints are unreachable loopback. Mock tests plan only. No live apply entrypoint.

Two private-only servers, separate networks/subnets, independent public ingress guards, matching image and resource class, cloud-init with separate public keys, ownership and two-hour maximum lease. The sample image and keys in mock plans are fixtures. The rendered cloud-config is separately schema-validated with generated test keys. Hetzner Cloud Firewalls do not filter private traffic; the separate networks are the isolation boundary. The local pair script tests an analogous Docker boundary, not Hetzner's implementation. No live management route, cloud VM boot, actual provider cleanup or public probe is established here.
