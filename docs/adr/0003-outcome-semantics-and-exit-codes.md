# ADR-003: Outcome semantics and exit codes

- Status: Proposed (for maintainer review)
- Date: 2026-12-14
- Architecture: v3
- Scope: INV-01, INV-02, INV-06, INV-07, INV-10; Phase A/B

## Context and problem statement

Native InSpec results do not directly distinguish all reasons for skipped or failed evaluation. Missing checks, ambiguous skips and failed stages must never create a successful audit.

## Decision outcome

Retain native InSpec JSON as the source of executed control outcomes. Derive one compact `summary.json` using a small tested Ruby standard-library script, not a second policy engine. Confirm actual native fields and process statuses with the pinned runtime in Phase A.

| Canonical status | Rule |
|---|---|
| PASS | Expected control executed completely, all required assertions passed, required gates valid. |
| FAIL | A valid executed assertion confirms a security violation. |
| SKIPPED | Explicit policy-permitted waiver, with matching control ID, justification and active expiration; never PASS. |
| NOT_APPLICABLE | Approved applicability marker and independently successful applicability predicate establish non-applicability. |
| MISSING_EVIDENCE | Required gate identifies missing, stale, incomplete, inaccessible or unverifiably bound evidence. |
| ERROR | Exception, invalid result, unexpected skip, failed privilege gate, malformed evidence or missing expected control/report. |

Use an allowlisted mapping, never generic text inference. Gate controls identify the reason using controlled machine-readable metadata. Dependent skips reference the exact gate ID and inherit its validated MISSING_EVIDENCE or ERROR. An `N/A:` or `MISSING_EVIDENCE:` string alone cannot justify an outcome; check the approved control contract and corresponding predicate/gate. Unknown skips, invalid/expired waiver-based skips and exceptions are ERROR. A waiver never cancels a recorded error or confirmed violation from an executed assertion. Required identity, evidence-integrity and execution gates cannot be waived.

Check an independently selected expected-control inventory for the declared scope, including required assertions/gates where specified. Do not infer expected coverage solely from results. Missing/duplicate/ambiguous results or unexpected empty assertions are ERROR. For multiple results retain every assertion outcome; never let a pass erase a fail, error or incomplete required check. Separate host/provider/external findings; preserve confirmed violations even if another assertion of the same control errors. Allow explicitly limited host-only success, never label it full compliance.

`summary.json` includes `run` (identity, timestamps, scope, versions/revisions, expected coverage, stage outcomes), `findings` (stable control ID, layer, status, severity, required flag, reason, evidence/report references and assertion outcomes), counts, `complete`, overall verdict and `exit_code`. Set completeness false on missing required evidence, execution errors or incomplete required coverage; distinguish full scope from host-only and report waivers separately. Produce a summary for recoverable stage failures even when a native report is absent; if summary writing itself fails, return ERROR and do not publish a stale summary as current.

## Exit contract

| Code | Meaning |
|---:|---|
| 1 | ERROR |
| 2 | FAIL |
| 3 | Required MISSING_EVIDENCE |
| 0 | Required controls satisfied or explicitly permitted waivers/non-applicability within requested scope |

Precedence is 1 > 2 > 3 > 0. All findings remain visible regardless of exit code. An observed ERROR (including unknown skip) produces code 1; confirmed unwaived violation produces code 2 in the absence of ERROR. Optional missing evidence is still reported; it cannot be represented as PASS. Record native Cinc exit codes separately; do not blindly translate them or use `|| true` to discard them. `scripts/audit.sh` is the exact exit-code interface for CI; Make may return its own generic failure code.

## Confirmation: Phase A/B

- [ ] Capture native reporter fixtures and waiver metadata from Phase A.
- [ ] Unknown skips, exceptions, expired waivers, missing or duplicate expected controls return ERROR.
- [ ] Valid waiver and verified N/A are distinguished; marker without a valid predicate cannot pass.
- [ ] Evidence gate and dependent skips normalize consistently; no missing required evidence becomes PASS.
- [ ] Mixed FAIL + MISSING_EVIDENCE returns 2; ERROR + FAIL returns 1; all three returns 1; all findings survive.
- [ ] Missing report after a failed stage still yields a summary with code 1.
- [ ] Explicit host-only scope cannot claim full compliance; passing layers never erase failing layers.
