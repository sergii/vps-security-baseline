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
run=(env -i "HOME=$work/home" "PATH=$PATH" TF_IN_AUTOMATION=1 "$work/bin/tofu" "-chdir=$work/config")
"${run[@]}" version | tee "$out/version.txt"
"${run[@]}" fmt -check -diff -recursive
"${run[@]}" init -backend=false -input=false -lockfile=readonly -no-color 2>&1 | tee "$out/init.log"
"${run[@]}" validate -no-color 2>&1 | tee "$out/validate.log"
"${run[@]}" test -no-color 2>&1 | tee "$out/test.log"
# Review the mock plan without publishing raw plan data.
"${run[@]}" test -verbose -json -no-color > "$work/mock-plan.jsonl"
ruby "$root/tests/acceptance/phase-c/private-plan-gate.rb" "$work/mock-plan.jsonl" | tee "$out/plan-gate.log"
cmp "$root/lab/hetzner/offline/.terraform.lock.hcl" "$work/config/.terraform.lock.hcl"
cp "$work/config/.terraform.lock.hcl" "$out/provider-lock.hcl"
# Render actual HCL cloud-config with freshly generated synthetic public keys.
ssh-keygen -q -t ed25519 -N '' -f "$work/admin"
ssh-keygen -q -t ed25519 -N '' -f "$work/audit"
admin=$(awk '{print $1 " " $2}' "$work/admin.pub")
audit=$(awk '{print $1 " " $2}' "$work/audit.pub")
ruby -rjson -e 'puts JSON.generate(run_id:"mock-render",image_id:"123456",lease:{created_at:"2026-12-14T12:00:00Z",expires_at:"2026-12-14T13:00:00Z"},public_keys:{admin:ARGV[0],audit:ARGV[1]})' "$admin" "$audit" > "$work/render.tfvars.json"
printf '%s\n' 'base64encode("#cloud-config\n${yamlencode(local.bootstrap)}")' | "${run[@]}" console -var-file="$work/render.tfvars.json" -no-color | ruby -rjson -rbase64 -e 'print Base64.strict_decode64(JSON.parse(STDIN.read))' > "$work/cloud-config.yml"
cloud-init schema --config-file "$work/cloud-config.yml" 2>&1 | tee "$out/cloud-init-schema.log"
echo 'PASS rendered cloud-init schema; no VM boot'
