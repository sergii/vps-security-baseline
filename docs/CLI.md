# CLI quickstart (development)

`baselinectl` is a provisional name for the VPS Security Baseline command facade. The repository is not renamed. No production audit is available yet.

From a checkout on Linux or macOS:

```bash
export PATH="$PWD/bin:$PATH"
baselinectl help
baselinectl version
baselinectl init
baselinectl doctor
baselinectl audit --fixture healthy
```

`init` creates `inventory.example.yml` in the selected existing directory without overwriting it. It is an example, not active configuration. `doctor` verifies local prerequisites, the configured Docker daemon and cached pinned image; it does not pull images, test SSH connectivity or certify any target. For fixture prerequisites see [Phase B](PHASE-B.md). Use a trusted local Docker context. Fixture execution may pull the pinned runtime via the existing runner if it is not cached.

The fixture audit writes an artifact-directory path to stdout and retains the runner's 0/1/2/3 exit codes. Synthetic fixture results cannot establish server compliance. Live audit invocations fail with exit 1. Never put tokens or keys in inventory examples or Git.

Future commands, configuration and production execution sequence are documented in [ADR-006](adr/0006-public-cli-and-product-interface.md). Existing Make targets remain developer/test interfaces. Run `bash tests/unit/cli_test.sh` for dispatcher contract tests, which require no Docker or cloud credentials.
