#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/repo/bin" "$tmp/repo/scripts" "$tmp/repo/runtime" "$tmp/stubs" "$tmp/config space"
cp "$root/bin/baselinectl" "$tmp/repo/bin/"
cp "$root/runtime/cinc-image.txt" "$tmp/repo/runtime/"
cp "$root/scripts/production-host-runtime.sh" "$tmp/repo/scripts/"
cli="$tmp/repo/bin/baselinectl"
cat > "$tmp/repo/scripts/audit.sh" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$CALL_LOG"
exit "$FIXTURE_EXIT"
STUB
cat > "$tmp/stubs/docker" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  'info'|'image inspect cincproject/auditor@sha256:'*) exit "${DOCKER_EXIT:-0}" ;;
  *) exit 99 ;;
esac
STUB
# Only presence of SSH is checked; executing it is not allowed in this test.
printf '#!/usr/bin/env bash\nexit 99\n' > "$tmp/stubs/ssh"
chmod +x "$tmp/stubs/docker" "$tmp/stubs/ssh"
export PATH="$tmp/stubs:$PATH" CALL_LOG="$tmp/call.log" FIXTURE_EXIT=0 DOCKER_EXIT=0
count=0
run() {
  expected=$1; shift
  rc=0; "$cli" "$@" > "$tmp/out" 2> "$tmp/err" || rc=$?
  [[ $rc == "$expected" ]] || { echo "FAIL $*: expected $expected got $rc" >&2; cat "$tmp/err" >&2; exit 1; }
  count=$((count+1)); printf 'PASS exit %s: %s\n' "$expected" "$*"
}
run 0; grep -q 'development CLI' "$tmp/out"
run 0 --help
run 0 version; grep -qx 'baselinectl 0.1.0-dev' "$tmp/out"
run 1 version extra
run 1 unknown
run 1 ""
run 1 help extra
run 1 doctor extra
run 0 init "$tmp/config space"
file="$tmp/config space/inventory.example.yml"
grep -qx 'targets: {}' "$file"
cp "$file" "$tmp/original"
run 1 init "$tmp/config space"; cmp "$tmp/original" "$file"
rm "$file"; ln -s "$tmp/nonexistent" "$file"
run 1 init "$tmp/config space"; [[ ! -e "$tmp/nonexistent" ]]
run 1 init "$tmp/absent"
run 0 doctor; grep -q 'live audit readiness not evaluated' "$tmp/out"
DOCKER_EXIT=1 run 1 doctor
printf 'bad\n' > "$tmp/repo/runtime/cinc-image.txt"
run 1 doctor; grep -q 'invalid pinned' "$tmp/err"
cp "$root/runtime/cinc-image.txt" "$tmp/repo/runtime/"
mv "$tmp/repo/scripts/audit.sh" "$tmp/repo/scripts/audit.saved"
run 1 doctor; grep -q 'ERROR audit runner' "$tmp/err"
mv "$tmp/repo/scripts/audit.saved" "$tmp/repo/scripts/audit.sh"
mv "$tmp/repo/scripts/production-host-runtime.sh" "$tmp/runtime.saved"
run 1 doctor; grep -q 'ERROR host runtime' "$tmp/err"
mv "$tmp/runtime.saved" "$tmp/repo/scripts/production-host-runtime.sh"
run 1 audit; [[ ! -e "$CALL_LOG" ]]
run 1 audit production; [[ ! -e "$CALL_LOG" ]]
run 1 audit --fixture invalid; [[ ! -e "$CALL_LOG" ]]
run 1 audit --fixture healthy extra; [[ ! -e "$CALL_LOG" ]]
for code in 0 1 2 3; do
  FIXTURE_EXIT=$code run "$code" audit --fixture healthy
  printf '%s\n' --fixture healthy > "$tmp/expected"; cmp "$tmp/expected" "$CALL_LOG"
done
printf 'PASS %s CLI cases (stubbed Docker, SSH presence and fixture runner)\n' "$count"
