#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/repo/scripts" "$tmp/repo/runtime" "$tmp/repo/profiles/host" "$tmp/stubs" "$tmp/artifacts" "$tmp/state"
chmod 700 "$tmp/artifacts"
cp "$root/scripts/production-host-runtime.sh" "$tmp/repo/scripts/"
printf 'cincproject/auditor@sha256:%064d\n' 0 > "$tmp/repo/runtime/cinc-image.txt"
for file in inventory policy key known; do printf 'fixture\n' > "$tmp/$file"; done
chmod 600 "$tmp/key"
export STUB_STATE="$tmp/state" PATH="$tmp/stubs:$PATH" STUB_CASE=success
cat > "$tmp/stubs/docker" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
s=$STUB_STATE
printf '%s\n' "$*" >> "$s/calls"
id=$(printf '%064d' 1)
package=production-host.111111111111111111111111
case "$1 $2" in
  'container inspect')
    [[ -f $s/name ]] || exit 1
    label=$(<"$s/label")
    [[ $STUB_CASE != foreign ]] || label=foreign
    printf '%s %s %s %s false\n' "$id" "$label" "$(<"$s/status")" "$(<"$s/code")" ;;
  'container rm')
    [[ $3 == --force && $4 == "$id" ]] || exit 99
    [[ $STUB_CASE != cleanup || $(<"$s/phase") != audit ]] || exit 1
    rm "$s/name" ;;
  'container ls')
    [[ ! -f $s/name ]] || printf '%s\n' "$id" ;;
  'network inspect') printf 'true\n' ;;
  *)
    case "$1" in
      create)
        [[ ! -f $s/name ]] || exit 99
        [[ $STUB_CASE != create-error ]] || { printf "SECRET-CANARY\n" >&2; exit 1; }
        shift
        while [[ $# -gt 0 ]]; do
          case "$1" in
            --name) printf '%s' "$2" > "$s/name"; printf '%s' "${2##*-}" > "$s/phase"; shift 2 ;;
            --label) printf '%s' "${2#*=}" > "$s/label"; shift 2 ;;
            --mount)
              case "$2" in
                *,dst=/artifacts) v=${2#type=bind,src=}; printf '%s' "${v%,dst=/artifacts}" > "$s/artifacts" ;;
                *,dst=/audit) v=${2#type=bind,src=}; printf '%s' "${v%,dst=/audit}" > "$s/directory" ;;
              esac
              shift 2 ;;
            *) shift ;;
          esac
        done
        printf created > "$s/status"; printf 0 > "$s/code"; printf '%s\n' "$id" ;;
      start)
        [[ $2 == "$id" ]] || exit 99
        case $(<"$s/phase") in
          planner)
            d="$(<"$s/artifacts")/$package"
            [[ $STUB_CASE != badname ]] || d="$(<"$s/artifacts")/unsafe-package"
            (umask 077; mkdir -p "$d/config" "$d/reports"; touch "$d/run.json"; for f in known_hosts config.json inputs.yml ssh_config; do touch "$d/config/$f"; done)
            if [[ $STUB_CASE == multiple ]]; then mkdir "$(<"$s/artifacts")/extra"; fi ;;
          audit)
            case "$STUB_CASE" in fail) printf 100 > "$s/code" ;; error) printf 255 > "$s/code" ;; esac ;;
          finalizer)
            case "$STUB_CASE" in fail) printf 2 > "$s/code" ;; error) printf 1 > "$s/code" ;; esac
            (umask 077; printf '{}\n' > "$(<"$s/directory")/summary.json") ;;
        esac
        printf exited > "$s/status" ;;
      *) exit 99 ;;
    esac ;;
esac
STUB
chmod +x "$tmp/stubs/docker"
cli="$tmp/repo/scripts/production-host-runtime.sh"
run() {
  local expected=$1 scenario=$2 rc=0
  shift 2
  rm -f "$STUB_STATE"/*
  STUB_CASE=$scenario bash "$cli" "$@" > "$tmp/stdout" 2> "$tmp/stderr" || rc=$?
  [[ $rc == "$expected" ]] || { printf 'FAIL %s: expected %s got %s\n' "$scenario" "$expected" "$rc"; cat "$tmp/stderr"; exit 1; }
  printf 'PASS %s: exit %s\n' "$scenario" "$rc"
}
args=(web-01 "$tmp/inventory" "$tmp/policy" "$tmp/key" "$tmp/known" "$tmp/artifacts")
for scenario in success fail error; do
  case $scenario in success) expected=0 ;; fail) expected=2 ;; error) expected=1 ;; esac
  run "$expected" "$scenario" "${args[@]}"
  [[ -f $(<"$tmp/stdout") && ! -f $STUB_STATE/name ]]
  [[ $(grep -c '^create ' "$STUB_STATE/calls") == 3 ]]
  [[ $(grep -c '^container rm --force ' "$STUB_STATE/calls") == 3 ]]
  [[ $(grep -c '^create .*--network none' "$STUB_STATE/calls") == 2 ]]
  [[ $(grep -c '^create .*dst=/client-key,readonly' "$STUB_STATE/calls") == 1 ]]
  ! grep -q 'docker.sock' "$STUB_STATE/calls"
  ! grep -q '^logs ' "$STUB_STATE/calls"
done
run 1 cleanup "${args[@]}"
[[ ! -s $tmp/stdout && $(grep -c '^create ' "$STUB_STATE/calls") == 2 ]]
run 1 foreign "${args[@]}"
! grep -q '^container rm' "$STUB_STATE/calls"
! grep -q '^start ' "$STUB_STATE/calls"
run 1 badname "${args[@]}"
[[ $(grep -c '^create ' "$STUB_STATE/calls") == 1 && ! -s $tmp/stdout ]]
grep -qx 'baselinectl: host runtime failed (package)' "$tmp/stderr"
run 1 multiple "${args[@]}"
[[ $(grep -c '^create ' "$STUB_STATE/calls") == 1 && ! -s $tmp/stdout ]]
grep -qx 'baselinectl: host runtime failed (package)' "$tmp/stderr"
run 1 create-error "${args[@]}"
[[ ! -s $tmp/stdout ]]
grep -qx 'baselinectl: host runtime failed (planner)' "$tmp/stderr"
! grep -q SECRET-CANARY "$tmp/stderr"
grep -q '^planner create cleanup_unconfirmed none no$' "$tmp/artifacts"/host-runtime.*/runtime-status
chmod 644 "$tmp/key"
run 1 permissions "${args[@]}"
[[ ! -e $STUB_STATE/calls ]]
chmod 600 "$tmp/key"
run 1 arguments "${args[@]}" extra
[[ ! -e $STUB_STATE/calls ]]
run 1 path web-01 "$tmp/inventory" "$tmp/policy" "$tmp/key" "$tmp/known" "$tmp/artifacts"$'\n'
[[ ! -e $STUB_STATE/calls ]]
printf 'PASS 11 runtime contract cases (stubbed Docker)\n'
