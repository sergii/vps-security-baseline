# VPS Security Baseline

Reusable executable security specification for VPS infrastructure. Architecture v3 is frozen; Phase A runtime acceptance is complete; Phase B synthetic evidence and outcome acceptance is complete; both lab lifecycle spikes passed; Phase C offline validation is in development. This is not yet a production auditor.

- [Development CLI quickstart](docs/CLI.md)
- [Architecture](docs/ARCHITECTURE.md)
- [ADRs](docs/adr/README.md)
- [Testing laboratory](docs/TESTING.md)
- [Phase A results and instructions](docs/PHASE-A.md)
- [Phase B results and contract](docs/PHASE-B.md)
- [Laboratory framework research](docs/LAB-FRAMEWORKS.md)
- [Phase C laboratory design](docs/PHASE-C.md)

Run `make phase-a` on a Linux/macOS Docker host with access to Docker Hub and GitHub. It uses synthetic controls and creates no cloud resources. Artifacts are written under `artifacts/phase-a.*/`. `make test` runs local verifier unit tests (Ruby required only for this developer shortcut; the actual Phase A verifier runs using packaged Ruby).
