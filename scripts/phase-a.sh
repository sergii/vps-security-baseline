#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
platform=${CINC_PLATFORM:-linux/amd64}
if [[ ! $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]; then
  echo 'Runtime must be pinned to an immutable Cinc digest.' >&2; exit 1
fi
mkdir -p "$root/artifacts"
out=$(mktemp -d "$root/artifacts/phase-a.XXXXXXXX")
echo "Phase A artifacts: $out"
if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
  printf 'BLOCKED: Docker daemon unavailable. No runtime tests executed.\n' | tee "$out/preflight.txt" >&2
  exit 1
fi
docker pull --platform "$platform" "$image" > "$out/pull.log" 2>&1
docker image inspect "$image" > "$out/image-inspect.json"
printf '%s\n' "$image" > "$out/image.txt"
printf '%s\n' "$platform" > "$out/platform.txt"
# No credentials, sockets, host networking or privileged containers.
run=(docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp --platform "$platform" --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$out:/artifacts:rw" -w /repo)
"${run[@]}" "$image" version > "$out/cinc-version.txt" 2>&1
cat "$out/cinc-version.txt"
if ! grep -Eq '(^|[^0-9])7\.[0-9]+' "$out/cinc-version.txt"; then echo 'Expected Cinc major 7' >&2; exit 1; fi
# Discover packaged Ruby rather than assuming a fixed Omnibus/Habitat path.
"${run[@]}" --entrypoint /bin/sh "$image" -c '
  for candidate in $(find /opt /hab /usr/local -type f -path "*/bin/ruby" 2>/dev/null || :) $(command -v ruby 2>/dev/null || :); do
    if [ -x "$candidate" ] && "$candidate" -rjson -e "exit 0" >/dev/null 2>&1; then printf "%s\n" "$candidate"; exit 0; fi
  done
  exit 1
' > "$out/ruby-path.txt"
ruby_path=$(<"$out/ruby-path.txt")
[[ $ruby_path == /* && $ruby_path != *$'\n'* ]]
"${run[@]}" --entrypoint "$ruby_path" "$image" --version > "$out/ruby-version.txt"
cat "$out/ruby-version.txt"
for name in pass fail skip exception waiver-no-run waiver-run expired-waiver resources wrapper; do
  args=()
  if [[ -f tests/acceptance/phase-a/$name.yml ]]; then
    args+=(--waiver-file "/repo/tests/acceptance/phase-a/$name.yml")
  fi
  code=0
  "${run[@]}" "$image" exec "/repo/tests/acceptance/phase-a/profiles/$name" -t local:// --no-create-lockfile --reporter "json:/artifacts/$name.json" "${args[@]}" > "$out/$name.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$out/$name.exit"
done
# Print synthetic case diagnostics only; never use this for real VPS evidence.
for name in pass fail skip exception waiver-no-run waiver-run expired-waiver resources wrapper; do
  printf '%s native exit: %s\n' "$name" "$(cat "$out/$name.exit")"
  if [[ ! -s "$out/$name.json" ]]; then tail -n 20 "$out/$name.log"; fi
done
# Run the verification using the same pinned runtime, not a host Ruby.
"${run[@]}" --entrypoint "$ruby_path" "$image" /repo/tests/acceptance/phase-a/verify.rb /artifacts
