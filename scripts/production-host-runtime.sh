#!/usr/bin/env bash
# Internal Bash runtime. Public activation remains gated by acceptance.
# No host Ruby, generated shell commands, or Docker socket mounts.
production_host_run() (
  set -euo pipefail
  umask 077
  export LC_ALL=C
  local failure=preflight
  fail() { printf 'baselinectl: host runtime failed (%s)\n' "$failure" >&2; exit 1; }
  [[ $# == 7 ]] || fail
  local target=$1 inventory=$2 policy=$3 key=$4 known=$5 artifacts=$6 network=$7
  local root image uid gid control token package run_id directory
  root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P) || fail
  uid=$(id -u); gid=$(id -g)
  [[ $uid != 0 && $target =~ ^[a-z][a-z0-9-]{0,62}$ ]] || fail
  safe_chars() { [[ $1 != *','* && $1 != *'"'* && $1 != *[![:print:]]* ]]; }
  safe_path() { [[ $1 == /* ]] && safe_chars "$1"; }
  absolute() {
    local parent leaf
    [[ -n $1 && ! -L $1 ]] && safe_chars "$1" || return 1
    parent=$(cd -- "$(dirname -- "$1")" && pwd -P) || return 1
    leaf=$(basename -- "$1") || return 1
    if [[ $leaf == . ]]; then printf '%s\n' "$parent"; else printf '%s/%s\n' "${parent%/}" "$leaf"; fi
  }
  mode() { stat -c '%a' -- "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
  for name in inventory policy key known artifacts; do
    local value=${!name}
    value=$(absolute "$value") || fail
    safe_path "$value" || fail
    printf -v "$name" '%s' "$value"
  done
  for value in "$inventory" "$policy" "$key" "$known"; do [[ -f $value && ! -L $value && -r $value ]] || fail; done
  [[ -O $key && $(mode "$key") =~ ^(400|600)$ ]] || fail
  [[ -d $artifacts && ! -L $artifacts && -O $artifacts && $(mode "$artifacts") == 700 ]] || fail
  safe_path "$root" || fail
  [[ -f $root/runtime/cinc-image.txt && ! -L $root/runtime/cinc-image.txt ]] || fail
  image=$(<"$root/runtime/cinc-image.txt")
  [[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]] || fail
  control=$(mktemp -d "$artifacts/host-runtime.XXXXXXXXXX") || fail
  token=${control##*.}
  [[ $token =~ ^[a-zA-Z0-9]{10}$ ]] || fail
  mkdir "$control/packages"
  local active='' owned_id='' child='' output='' timed_out=no
  local observed_id='' observed_status='' observed_exit='' observed_oom=''
  local state code confirmed
  local format='{{.Id}} {{index .Config.Labels "org.baselinectl.execution"}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}'
  # Bound each Docker client independently; a timed-out client is not proof
  # that its container stopped. Container cleanup is checked separately.
  bounded() {
    local limit=$1 started=$SECONDS rc=0
    shift
    timed_out=no
    "$@" & child=$!
    while kill -0 "$child" 2>/dev/null; do
      if (( SECONDS - started >= limit )); then
        timed_out=yes
        kill -KILL "$child" 2>/dev/null || :
        break
      fi
      sleep 0.1
    done
    wait "$child" || rc=$?
    child=''
    [[ $timed_out == no ]] || return 124
    return "$rc"
  }
  capture() {
    # Small metadata only. Do not forward arbitrary Docker diagnostics.
    output=''
    bounded 15 "$@" > "$control/metadata" 2>/dev/null || return 1
    [[ $(wc -c < "$control/metadata") -le 1024 ]] || return 1
    output=$(<"$control/metadata")
  }
  inspect_owned() {
    local extra label
    capture docker container inspect --format "$format" "$active" || return 1
    IFS=' ' read -r observed_id label observed_status observed_exit observed_oom extra <<< "$output"
    [[ -z $extra && $observed_id =~ ^[a-f0-9]{64}$ && $label == "$token" &&
       ( -z $owned_id || $observed_id == "$owned_id" ) &&
       $observed_status =~ ^(created|running|exited|dead|paused|restarting|removing)$ &&
       $observed_exit =~ ^(0|[1-9][0-9]{0,2})$ && $observed_exit -le 255 &&
       $observed_oom =~ ^(true|false)$ ]]
  }
  cleanup_owned() {
    [[ -n $active ]] || return 0
    inspect_owned || return 1
    owned_id=$observed_id
    bounded 15 docker container rm --force "$owned_id" >/dev/null 2>&1 || return 1
    capture docker container ls --all --quiet --no-trunc --filter "id=$owned_id" || return 1
    [[ ! -s $control/metadata ]] || return 1
    active=''; owned_id=''
  }
  finish() {
    local rc=$?
    trap - EXIT
    trap '' INT TERM
    if [[ -n $child ]]; then kill -KILL "$child" 2>/dev/null || :; wait "$child" 2>/dev/null || :; child=''; fi
    if [[ -n $active ]]; then cleanup_owned || rc=1; fi
    exit "$rc"
  }
  trap finish EXIT
  trap 'exit 1' INT TERM
  # The executable entry point always uses bridge. The sourced fixture
  # harness may select only its independently verified internal network.
  failure=network
  if [[ $network != bridge ]]; then
    [[ $network =~ ^vps-c2-[a-z0-9]+-(hardened|noncompliant)$ ]] || fail
    capture docker network inspect --format '{{.Internal}}' "$network" || fail
    [[ $output == true ]] || fail
  fi
  local -a base=(--pull=never --platform linux/amd64 --user "$uid:$gid" --cap-drop ALL --security-opt no-new-privileges -e HOME=/tmp)
  # No attached long-running client; inspect the daemon's actual exit state.
  # The isolated planner writes exactly one directory. No Docker logs are needed.
  execute() {
    local phase=$1 limit=$2 started rc=0 step=create
    shift 2
    [[ -z $active ]] || return 1
    active="baselinectl-$token-$phase"; owned_id=''
    state=execution_error; code=none; confirmed=no
    if bounded 15 docker create --name "$active" --label "org.baselinectl.execution=$token" "${base[@]}" "$@" >/dev/null 2>&1 && inspect_owned && [[ $observed_status == created ]]; then
      owned_id=$observed_id
      step=start
      if bounded 15 docker start "$owned_id" >/dev/null 2>&1; then
        step=inspect_exit
        started=$SECONDS
        while (( SECONDS - started < limit )); do
          inspect_owned || break
          if [[ $observed_status == exited ]]; then
            if [[ $observed_oom == false ]]; then state=exited; code=$observed_exit; fi
            break
          fi
          [[ $observed_status == running || $observed_status == created ]] || break
          sleep 0.2
        done
        if [[ $state == execution_error ]] && (( SECONDS - started >= limit )); then state=timeout_or_signal; fi
      fi
    fi
    if cleanup_owned; then confirmed=yes; else state=cleanup_unconfirmed; code=none; fi
    printf '%s %s %s %s %s\n' "$phase" "$step" "$state" "$code" "$confirmed" >> "$control/runtime-status"
    return "$rc"
  }
  failure=planner
  execute planner 60 --network none --log-driver none \
    --mount "type=bind,src=$root,dst=/repo,readonly" \
    --mount "type=bind,src=$inventory,dst=/inventory.yml,readonly" \
    --mount "type=bind,src=$policy,dst=/policy.yml,readonly" \
    --mount "type=bind,src=$known,dst=/known_hosts,readonly" \
    --mount "type=bind,src=$control/packages,dst=/artifacts" \
    --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/scripts/production_host_package.rb \
    prepare /inventory.yml /policy.yml "$target" /artifacts /known_hosts
  [[ $state == exited && $code == 0 && $confirmed == yes ]] || fail
  failure=package
  shopt -s nullglob dotglob
  local -a packages=("$control/packages/"*)
  shopt -u nullglob dotglob
  [[ ${#packages[@]} == 1 ]] || fail
  package=${packages[0]##*/}
  [[ $package =~ ^production-host\.[a-f0-9]{24}$ ]] || fail
  run_id=${package#production-host.}; directory="$control/packages/$package"
  for value in "$directory" "$directory/config" "$directory/reports"; do
    [[ -d $value && ! -L $value && -O $value && $(mode "$value") == 700 ]] || fail
  done
  for value in "$directory/run.json" "$directory/config/known_hosts" "$directory/config/config.json" "$directory/config/inputs.yml" "$directory/config/ssh_config"; do
    [[ -f $value && ! -L $value && -O $value && $(mode "$value") == 600 ]] || fail
  done
  failure=audit
  execute audit 90 --network "$network" --log-driver none \
    --mount "type=bind,src=$directory/config,dst=/keys,readonly" \
    --mount "type=bind,src=$key,dst=/client-key,readonly" \
    --mount "type=bind,src=$directory/config/known_hosts,dst=/etc/ssh/ssh_known_hosts,readonly" \
    --mount "type=bind,src=$root/profiles/host,dst=/profile,readonly" \
    --mount "type=bind,src=$directory/reports,dst=/artifacts" "$image" \
    exec /profile -t ssh://production --config /keys/config.json --input-file /keys/inputs.yml --no-create-lockfile --reporter json:/artifacts/host.json
  local audit_state=$state audit_code=$code audit_confirmed=$confirmed
  # Do not launch another container if ownership/removal is uncertain. The
  # private package remains for operator investigation, never a success.
  [[ $audit_confirmed == yes ]] || fail
  failure=finalizer
  execute finalizer 60 --network none --log-driver none \
    --mount "type=bind,src=$root,dst=/repo,readonly" \
    --mount "type=bind,src=$directory,dst=/audit" \
    --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/scripts/production_host_finalize.rb \
    /audit "$run_id" "$audit_state" "$audit_code" "$audit_confirmed"
  [[ $state == exited && $confirmed == yes && $code =~ ^[0123]$ && -f $directory/summary.json && ! -L $directory/summary.json ]] || fail
  printf '%s\n' "$directory/summary.json"
  exit "$code"
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  [[ $# == 6 ]] || { printf 'baselinectl: internal host runtime requires six arguments\n' >&2; exit 1; }
  production_host_run "$@" bridge
fi
