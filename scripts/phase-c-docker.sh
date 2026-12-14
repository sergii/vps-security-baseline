#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
mkdir -p artifacts
out=$(mktemp -d "$root/artifacts/phase-c.docker.XXXXXXXX")
work=$(mktemp -d)
name="vps-c2-engine-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
cleanup() {
  local rc=0 v role
  for v in hardened noncompliant; do
    for role in running planned; do
      if docker container inspect "$name-$v-$role" >/dev/null 2>&1; then docker rm -f "$name-$v-$role" >/dev/null || rc=1; fi
    done
    if docker network inspect "$name-$v" >/dev/null 2>&1; then docker network rm "$name-$v" >/dev/null || rc=1; fi
  done
  return "$rc"
}
finish() { local rc=$?; cleanup || rc=1; rm -rf -- "$work"; exit "$rc"; }
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker pull --platform linux/amd64 ubuntu:24.04 > "$out/base-pull.log" 2>&1
base=$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')
docker pull --platform linux/amd64 "$image" > "$out/cinc-pull.log" 2>&1
printf '%s\n' "$base" > "$out/base-digest.txt"
for v in hardened noncompliant; do
  mkdir "$work/$v"
  docker network create --internal "$name-$v" >/dev/null
  opts=(--cap-drop ALL --security-opt no-new-privileges)
  bind=127.0.0.1
  if [[ $v == noncompliant ]]; then opts=(); bind=0.0.0.0; fi
  running=$(docker run -d --name "$name-$v-running" --network "$name-$v" "${opts[@]}" "$base" sleep infinity)
  # Never start the proposed publish configuration. No host listener is created.
  planned=$(docker create --name "$name-$v-planned" --network "$name-$v" -p "$bind::8080" "$base" sleep infinity)
  [[ $(docker inspect "$running" --format '{{len .HostConfig.PortBindings}}') == 0 ]]
  [[ $(docker inspect "$planned" --format '{{.State.Status}}') == created ]]
  [[ $(docker network inspect "$name-$v" --format '{{.Internal}}') == true ]]
  # The trusted fixture manager alone talks to the Docker API. The auditor
  # receives only typed configuration facts, never a mounted socket.
  docker inspect "$running" "$planned" | ruby collectors/docker-fixture-projection.rb "$work/$v/workloads.json" "$running" "$planned"
  cp "$work/$v/workloads.json" "$out/$v.facts.json"
done
mkdir "$work/missing"
for v in hardened noncompliant missing; do
  code=0
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$work/$v:/fixture:ro" -v "$root/profiles/docker:/profile:ro" -v "$out:/artifacts:rw" "$image" exec /profile -t local:// --no-create-lockfile --reporter "json:/artifacts/$v.json" > "$out/$v.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$out/$v.exit"
done
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$out:/artifacts:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/verify-docker.rb /artifacts
for v in hardened noncompliant; do
  [[ $(docker inspect "$name-$v-planned" --format '{{.State.Status}}') == created ]]
  [[ $(docker inspect "$name-$v-running" --format '{{.State.Running}}') == true ]]
done
cleanup
echo 'PASS Engine fixture cleanup'
