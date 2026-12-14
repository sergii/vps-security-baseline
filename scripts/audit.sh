#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
# Phase B3 fixture-only runner. Do not accept production targets or credentials.
[[ $# == 2 && $1 == --fixture ]] || { echo 'Usage: audit.sh --fixture SCENARIO' >&2; exit 1; }
scenario=$2
case "$scenario" in
  healthy|host-fail|evidence-missing|host-unavailable|evidence-unavailable|malformed-report|mixed|host-only) ;;
  *) echo 'Unknown fixture scenario' >&2; exit 1 ;;
esac
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
mkdir -p artifacts
out=$(mktemp -d "$root/artifacts/phase-b.audit.XXXXXXXX")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
revision=$(git rev-parse HEAD)
printf '%s\n' "$out"
run=(docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$out:/artifacts:rw")
ruby_path=/opt/cinc-auditor/embedded/bin/ruby
# A runtime outage may prevent finalization itself; no success is emitted then.
"${run[@]}" -v "$tmp:/cases:rw" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/evidence_cases.rb generate /cases > "$out/setup.log" 2>&1 || { echo 'Fixture setup failed' >&2; exit 1; }
host_case=pass
case "$scenario" in host-fail|evidence-unavailable|mixed) host_case=fail;; esac
host_profile="/repo/tests/acceptance/phase-a/profiles/$host_case"
# A deliberately nonexistent profile simulates a recoverable stage failure.
[[ $scenario != host-unavailable ]] || host_profile=/repo/nonexistent-fixture
code=0
"${run[@]}" "$image" exec "$host_profile" -t local:// --no-create-lockfile --reporter json:/artifacts/host.json > "$out/host.log" 2>&1 || code=$?
printf '%s\n' "$code" > "$out/host.exit"
if [[ $scenario != host-only ]]; then
  evidence_case=valid
  case "$scenario" in evidence-missing|mixed) evidence_case=missing-file;; esac
  evidence_profile=/repo/profiles/evidence
  [[ $scenario != evidence-unavailable ]] || evidence_profile=/repo/nonexistent-fixture
  code=0
  "${run[@]}" -v "$tmp/$evidence_case:/fixture:ro" "$image" exec "$evidence_profile" -t local:// --no-create-lockfile --reporter json:/artifacts/evidence.json > "$out/evidence.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$out/evidence.exit"
  # Explicit fault injection into this synthetic report, never into real evidence.
  [[ $scenario != malformed-report ]] || printf '{broken' > "$out/evidence.json"
fi
code=0
"${run[@]}" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/finalize_fixture.rb /artifacts "$scenario" "$revision" "$image" "$started" "$(basename "$out")" >&2 || code=$?
[[ -s "$out/summary.json" ]] || { echo 'No current summary; finalization failed' >&2; exit 1; }
case "$code" in 0|1|2|3) exit "$code";; *) exit 1;; esac
