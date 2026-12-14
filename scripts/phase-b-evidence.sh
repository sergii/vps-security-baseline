#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
mkdir -p artifacts
out=$(mktemp -d "$root/artifacts/phase-b.evidence.XXXXXXXX")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
run=(docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro")
ruby_path=/opt/cinc-auditor/embedded/bin/ruby
"${run[@]}" -v "$tmp:/cases:rw" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/evidence_cases.rb generate /cases
for fixture in "$tmp"/*; do
  name=$(basename "$fixture")
  code=0
  "${run[@]}" -v "$fixture:/fixture:ro" -v "$out:/artifacts:rw" "$image" exec /repo/profiles/evidence -t local:// --no-create-lockfile --reporter "json:/artifacts/$name.json" > "$out/$name.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$out/$name.exit"
  if [[ ! -s "$out/$name.json" ]]; then tail -n 30 "$out/$name.log"; fi
done
"${run[@]}" -v "$out:/artifacts:rw" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-b/evidence_cases.rb verify /artifacts
