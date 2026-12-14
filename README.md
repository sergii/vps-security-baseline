# VPS Security Baseline

Reusable executable security specification for VPS infrastructure. Architecture v3 is frozen; this package implements the initial Phase A acceptance harness, not a production auditor.

- [Architecture](docs/ARCHITECTURE.md)
- [ADRs](docs/adr/README.md)
- [Testing laboratory](docs/TESTING.md)
- [Phase A status and instructions](docs/PHASE-A.md)

Run `make phase-a` on a Linux/macOS Docker host with access to Docker Hub and GitHub. It uses synthetic controls and creates no cloud resources. Artifacts are written under `artifacts/phase-a.*/`. `make test` runs local verifier unit tests (Ruby required only for this developer shortcut; the actual Phase A verifier runs using packaged Ruby).
