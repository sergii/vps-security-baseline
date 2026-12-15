#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/repo" "$work/summaries" artifacts
run_id=$(ruby -rsecurerandom -e 'print SecureRandom.hex(12)')
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
revision=$(git rev-parse HEAD)
# Isolated checkout prevents stale artifact reuse. All harnesses run even
# if an earlier one fails. Their results are never described as one VPS.
git archive "$revision" | tar -x -C "$work/repo"
mkdir -p "$work/repo/artifacts"
for entry in host:host docker:docker network:collectors; do
  name=${entry%%:*}
  script=${entry##*:}
  code=0
  bash "$work/repo/scripts/phase-c-$script.sh" > "$work/$name.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$work/repo/artifacts/$name.harness-exit"
  echo "$name harness exit: $code"
done
code=0
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$work/repo:/repo:ro" -v "$work/repo/artifacts:/input:rw" -v "$work/summaries:/output:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/verify-integration.rb /input /output "$run_id" "$started" "$revision" "$image" || code=$?
# Only normalized summaries leave the private composite run. Native report
# refs/hashes describe private evidence; no raw logs or keys are uploaded.
out=$(mktemp -d "$root/artifacts/phase-c.integration.XXXXXXXX")
cp "$work/summaries/"*.summary.json "$out/"
exit "$code"
