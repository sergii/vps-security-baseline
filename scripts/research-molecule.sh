#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
mkdir -p artifacts
out=$(mktemp -d "$root/artifacts/lab-molecule.XXXXXXXX")
work=$(mktemp -d)
name="vps-molecule-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
[[ $name =~ ^vps-molecule-[a-z0-9]+$ ]]
# An independent fallback handles ordinary failures. The hosted runner's VM
# is disposable; cloud resources would additionally require a TTL janitor.
cleanup() {
  docker rm -f "$name-target" >/dev/null 2>&1 || :
  docker network rm "$name" >/dev/null 2>&1 || :
  docker image rm "$name:fixture" >/dev/null 2>&1 || :
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export VPS_LAB_EXTERNAL_TARGET="$name" VPS_LAB_RESEARCH_DIR="$work" VPS_LAB_REPO="$root"
python3 -m venv "$work/venv"
# Pin direct dependencies; record the resolved transitive environment.
"$work/venv/bin/pip" install -r lab/research/molecule/requirements.txt > "$out/install.log" 2>&1 || { tail -n 40 "$out/install.log"; exit 1; }
"$work/venv/bin/pip" freeze > "$out/dependencies.txt"
export PATH="$work/venv/bin:$PATH"
molecule --version > "$out/molecule-version.txt"
ansible --version > "$out/ansible-version.txt"
cd "$root/lab/research/molecule"
started=$SECONDS
molecule test --scenario-name default > "$out/molecule.log" 2>&1 || { tail -n 80 "$out/molecule.log"; exit 1; }
printf '%s\n' "$((SECONDS-started))" > "$out/elapsed-seconds.txt"
tail -n 70 "$out/molecule.log"
# Cleanup must be successful before the fallback runs.
if docker container inspect "$name-target" >/dev/null 2>&1 ||
   docker network inspect "$name" >/dev/null 2>&1 ||
   docker image inspect "$name:fixture" >/dev/null 2>&1; then
  echo 'FAIL lifecycle cleanup' >&2
  exit 1
fi
echo 'PASS Molecule lifecycle and cleanup'
