# Agent instructions

Read docs/ARCHITECTURE.md, docs/adr/ and docs/TESTING.md before changes. Cinc Auditor is the sole compliance engine. Keep Phase A restricted to runtime acceptance; Phase B normalizes outcomes. Never mark unavailable evidence or unexecuted tests as PASS. No live or paid infrastructure, credentials, production changes or automatic remediation without explicit authorization. Only use synthetic fixtures in untrusted PR CI. Never publish sensitive reports. Record actual test commands and blockers; preserve native results and exit codes.
