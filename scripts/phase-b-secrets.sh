#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
mkdir -p artifacts
# Work outside upload paths until every assertion and canary check passes.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/output" "$tmp/negative"
run=(docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro")
ruby_path=/opt/cinc-auditor/embedded/bin/ruby
"${run[@]}" -v "$tmp:/cases:rw" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/secret_cases.rb generate /cases
for name in healthy exposed malformed; do
  fixture="$tmp/$name"
  cp "$fixture/evidence.json" "$tmp/output/$name.evidence.json"
  cp "$fixture/context.json" "$tmp/output/$name.context.json"
  code=0
  "${run[@]}" -v "$fixture:/fixture:ro" -v "$tmp/output:/artifacts:rw" "$image" exec /repo/profiles/evidence -t local:// --no-create-lockfile --reporter "json:/artifacts/$name.json" > "$tmp/output/$name.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$tmp/output/$name.exit"
done
# Check native logs/reports before invoking any verifier that might print them.
"${run[@]}" -v "$tmp:/cases:ro" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/secret_cases.rb scan /cases/output /cases/canary.txt
"${run[@]}" -v "$tmp/output:/artifacts:rw" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/secret_cases.rb verify /artifacts
"${run[@]}" -v "$tmp:/cases:ro" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/secret_cases.rb scan /cases/output /cases/canary.txt
# Prove that the guard actually fails on a planted leak, outside upload scope.
cp "$tmp/canary.txt" "$tmp/negative/planted.txt"
code=0
"${run[@]}" -v "$tmp:/cases:ro" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/secret_cases.rb scan /cases/negative /cases/canary.txt || code=$?
[[ $code == 1 ]] || { echo 'Canary negative control failed' >&2; exit 1; }
echo 'PASS publication guard rejects planted leak'
out=$(mktemp -d "$root/artifacts/phase-b.secrets.XXXXXXXX")
cp "$tmp/output/"* "$out/"
