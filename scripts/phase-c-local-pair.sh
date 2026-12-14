#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
name="vps-c1-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
[[ $name =~ ^vps-c1-[a-z0-9]+$ ]]
mode=${1:-normal}
[[ $mode == normal || $mode == inject-failure ]]
printf "FIXTURE_NAME=%s\n" "$name"
cleanup() {
  local rc=0 v
  for v in hardened noncompliant; do
    if docker container inspect "$name-$v" >/dev/null 2>&1; then
      docker rm -f "$name-$v" >/dev/null || rc=1
    fi
    if docker network inspect "$name-$v" >/dev/null 2>&1; then
      docker network rm "$name-$v" >/dev/null || rc=1
    fi
  done
  if docker image inspect "$name:fixture" >/dev/null 2>&1; then docker image rm "$name:fixture" >/dev/null || rc=1; fi
  return "$rc"
}
finish() { local rc=$?; cleanup || rc=1; rm -rf -- "$work"; exit "$rc"; }
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker pull --platform linux/amd64 ubuntu:24.04
base=$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')
docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$base" -t "$name:fixture" "$root/tests/acceptance/phase-a/ssh-target"
for v in hardened noncompliant; do
  mkdir "$work/$v"
  docker network create --internal "$name-$v" >/dev/null
  docker run -d --name "$name-$v" --network "$name-$v" "$name:fixture" >/dev/null
  ssh-keygen -q -t rsa -b 3072 -N '' -f "$work/$v/client"
  docker exec -i "$name-$v" sh -c 'install -d -m 700 -o audit -g audit /home/audit/.ssh; cat > /home/audit/.ssh/authorized_keys; chown audit:audit /home/audit/.ssh/authorized_keys; chmod 600 /home/audit/.ssh/authorized_keys' < "$work/$v/client.pub"
  docker exec "$name-$v" ssh-keygen -q -t rsa -b 3072 -N '' -f /etc/ssh/ssh_host_rsa_key
  docker exec "$name-$v" /usr/sbin/sshd -t
  docker exec -d "$name-$v" /usr/sbin/sshd -D -e
  docker exec "$name-$v" cat /etc/ssh/ssh_host_rsa_key.pub | awk -v host="$name-$v" '{print host " " $1 " " $2}' > "$work/$v/known_hosts"
  [[ $(docker network inspect "$name-$v" --format '{{.Internal}}') == true ]]
  [[ $(docker inspect "$name-$v" --format '{{len .HostConfig.PortBindings}}') == 0 ]]
  [[ $(docker inspect "$name-$v" --format '{{len .NetworkSettings.Networks}}') == 1 ]]
done
if [[ $mode == inject-failure ]]; then
  echo 'INJECTED_FAILURE_AFTER_CREATE'
  exit 42
fi
for v in hardened noncompliant; do
  actual=$(docker run --rm --network "$name-$v" -v "$work/$v:/keys:ro" "$name:fixture" ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/keys/known_hosts -o IdentitiesOnly=yes -i /keys/client "audit@$name-$v" id -un)
  [[ $actual == audit ]]
  echo "PASS $v verified private SSH"
done
# Probe the other target by its actual IP, not merely failed DNS resolution.
other=$(docker inspect "$name-noncompliant" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
docker run --rm --network "$name-hardened" "$name:fixture" bash -c 'if timeout 3 bash -c "echo >/dev/tcp/$1/22"; then exit 1; else exit 0; fi' _ "$other"
echo 'PASS cross-network TCP connection blocked'
# Verify normal cleanup; the separate failure run exercises the EXIT trap.
cleanup
for v in hardened noncompliant; do
  if docker container inspect "$name-$v" >/dev/null 2>&1 || docker network inspect "$name-$v" >/dev/null 2>&1; then exit 1; fi
done
if docker image inspect "$name:fixture" >/dev/null 2>&1; then exit 1; fi
echo 'PASS zero named fixture resources after cleanup'
