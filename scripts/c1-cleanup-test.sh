#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
code=0
bash "$root/scripts/phase-c-local-pair.sh" inject-failure > "$log" 2>&1 || code=$?
[[ $code == 42 ]] && grep -Fxq INJECTED_FAILURE_AFTER_CREATE "$log" || { tail -n 30 "$log"; exit 1; }
name=$(sed -n 's/^FIXTURE_NAME=//p' "$log")
[[ $name =~ ^vps-c1-[a-z0-9]+$ ]]
for v in hardened noncompliant; do
  if docker container inspect "$name-$v" >/dev/null 2>&1 || docker network inspect "$name-$v" >/dev/null 2>&1; then
    echo 'FAIL resources left after injected error'
    exit 1
  fi
done
if docker image inspect "$name:fixture" >/dev/null 2>&1; then exit 1; fi
echo 'PASS zero fixture resources after injected failure'
