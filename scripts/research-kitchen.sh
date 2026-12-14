#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
mkdir -p artifacts
out=$(mktemp -d "$root/artifacts/lab-kitchen.XXXXXXXX")
work=$(mktemp -d)
name="vps-kitchen-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
[[ $name =~ ^vps-kitchen-[a-z0-9]+$ ]]
export VPS_LAB_EXTERNAL_TARGET="$name" VPS_LAB_RESEARCH_DIR="$work" VPS_LAB_REPO="$root"
cleanup() {
  bash "$root/scripts/kitchen-fixture.sh" destroy >/dev/null 2>&1 || :
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/project"
cp lab/research/kitchen/{Gemfile,kitchen.yml} "$work/project/"
cd "$work/project"
export BUNDLE_GEMFILE="$work/project/Gemfile" BUNDLE_PATH="$work/bundle"
# Hosted runner Ruby may omit the Bundler executable. Install it only into
# the disposable research workspace, not the system or the auditor runtime.
export GEM_HOME="$work/gems"
export PATH="$GEM_HOME/bin:$PATH"
ruby --version > "$out/ruby-version.txt"
gem install bundler --version 2.6.9 --no-document > "$out/bundler-install.log" 2>&1 || { tail -n 40 "$out/bundler-install.log"; exit 1; }
bundle _2.6.9_ --version > "$out/bundler-version.txt"
bundle _2.6.9_ install > "$out/install.log" 2>&1 || { tail -n 50 "$out/install.log"; exit 1; }
cp Gemfile.lock "$out/Gemfile.lock"
bundle _2.6.9_ exec kitchen version > "$out/kitchen-version.txt"
started=$SECONDS
bundle _2.6.9_ exec kitchen test --destroy=always > "$out/kitchen.log" 2>&1 || { tail -n 100 "$out/kitchen.log"; exit 1; }
printf '%s\n' "$((SECONDS-started))" > "$out/elapsed-seconds.txt"
tail -n 85 "$out/kitchen.log"
grep -Fq 'PASS explicit idempotence probe' "$out/kitchen.log"
grep -Fq 'PASS wrong-host-key rejected' "$out/kitchen.log"
if docker container inspect "$name-target" >/dev/null 2>&1 ||
   docker network inspect "$name" >/dev/null 2>&1 ||
   docker image inspect "$name:fixture" >/dev/null 2>&1; then
  echo 'FAIL lifecycle cleanup' >&2
  exit 1
fi
echo 'PASS Kitchen lifecycle and cleanup'
