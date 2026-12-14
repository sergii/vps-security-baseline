#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$root/artifacts"
out=$(mktemp -d "$root/artifacts/phase-c.offline.XXXXXXXX")
version=1.13.11
zip="tofu_${version}_linux_amd64.zip"
curl --fail --silent --show-error --location "https://github.com/opentofu/opentofu/releases/download/v$version/$zip" -o "$work/$zip"
printf '%s  %s\n' '3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba' "$work/$zip" | sha256sum -c
unzip -q "$work/$zip" tofu -d "$work/bin"
cp -R "$root/lab/hetzner/offline" "$work/config"
mkdir "$work/home"
# Discard caller credentials, CLI config, TF_VAR and CLI arguments.
run=(env -i "HOME=$work/home" "PATH=$PATH" TF_IN_AUTOMATION=1 "$work/bin/tofu" "-chdir=$work/config")
"${run[@]}" version | tee "$out/version.txt"
"${run[@]}" fmt -check -recursive
"${run[@]}" init -backend=false -input=false -lockfile=readonly -no-color 2>&1 | tee "$out/init.log"
# One-time candidate generation, explicitly enabled by the bootstrap CI job.
# The committed ZIP hash has already been checked by readonly init. Obtain
# OpenTofu's canonical unpacked-package hash from the signed registry package.
if [[ ${1:-} == --generate-lock-candidate ]]; then
  "${run[@]}" providers lock -platform=linux_amd64 -no-color 2>&1 | tee "$out/lock-generation.log"
  grep -Fq 'zh:97c98b829ecea2c4904f1fcd558b3c36dc1cc9b129a579467caa05dcdbd22f00' "$work/config/.terraform.lock.hcl"
  grep -Fq '"h1:' "$work/config/.terraform.lock.hcl"
  cp "$work/config/.terraform.lock.hcl" "$out/provider-lock.candidate.hcl"
  rm -rf -- "$work/config/.terraform"
  "${run[@]}" init -backend=false -input=false -lockfile=readonly -no-color 2>&1 | tee "$out/init-candidate.log"
fi
"${run[@]}" validate -no-color 2>&1 | tee "$out/validate.log"
"${run[@]}" test -no-color 2>&1 | tee "$out/test.log"
cp "$work/config/.terraform.lock.hcl" "$out/provider-lock.hcl"
