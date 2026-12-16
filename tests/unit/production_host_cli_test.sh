#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/repo/bin" "$tmp/repo/scripts" "$tmp/config space"
cp "$root/bin/baselinectl" "$tmp/repo/bin/"
cat > "$tmp/repo/scripts/production-host-runtime.sh" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$CALL_LOG"
printf '/private/fixture/summary.json\n'
exit "$HOST_EXIT"
STUB
export CALL_LOG="$tmp/call.log" HOST_EXIT=0
cli="$tmp/repo/bin/baselinectl"
count=0
run() {
  local expected=$1 rc=0
  shift
  rm -f "$CALL_LOG"
  "$cli" "$@" > "$tmp/out" 2> "$tmp/err" || rc=$?
  [[ $rc == "$expected" ]] || { printf 'FAIL expected %s got %s: %s\n' "$expected" "$rc" "$*" >&2; cat "$tmp/err" >&2; exit 1; }
  count=$((count+1))
}
args=(web-01 --scope host --inventory "$tmp/config space/inventory.yml" --policy policy.yml --ssh-key key --known-hosts known --artifacts artifacts)
printf '%s\n' web-01 "$tmp/config space/inventory.yml" policy.yml key known artifacts > "$tmp/expected"
for code in 0 1 2 3; do
  HOST_EXIT=$code run "$code" audit "${args[@]}"
  cmp "$CALL_LOG" "$tmp/expected"
  grep -qx '/private/fixture/summary.json' "$tmp/out"
done
run 0 audit web-01 --known-hosts known --scope host --artifacts artifacts --ssh-key key --policy policy.yml --inventory "$tmp/config space/inventory.yml"
cmp "$CALL_LOG" "$tmp/expected"
reject() { run 1 "$@"; [[ ! -e $CALL_LOG && ! -s $tmp/out ]]; }
reject audit
reject audit web-01
reject audit web-01 --scope host
reject audit "${args[@]}" --scope host
reject audit "${args[@]}" --network bridge
reject audit "${args[@]}" --env prod
reject audit "${args[@]}" --fixture healthy
reject audit "${args[@]}" --policy
reject audit web-01 --scope full --inventory i --policy p --ssh-key k --known-hosts h --artifacts a
reject audit --scope host --inventory i --policy p --ssh-key k --known-hosts h --artifacts a
reject audit '../web-01' --scope host --inventory i --policy p --ssh-key k --known-hosts h --artifacts a
reject audit web-01 --scope host --inventory '' --policy p --ssh-key k --known-hosts h --artifacts a
reject audit web-01 --scope host --inventory --policy --policy p --ssh-key k --known-hosts h --artifacts a
reject audit web-01 --scope host --inventory i --policy p --ssh-key k --known-hosts h --artifacts a extra
mv "$tmp/repo/scripts/production-host-runtime.sh" "$tmp/runtime.saved"
reject audit "${args[@]}"
printf 'PASS %s host CLI cases (stubbed runtime, no Docker or SSH)\n' "$count"
