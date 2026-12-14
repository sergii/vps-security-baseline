#!/usr/bin/env bash
set -euo pipefail
umask 077
name=${VPS_LAB_EXTERNAL_TARGET:?}
work=${VPS_LAB_RESEARCH_DIR:?}
root=${VPS_LAB_REPO:?}
[[ $name =~ ^vps-kitchen-[a-z0-9]+$ ]]
owned() {
  [[ $(docker inspect "$name-target" --format '{{index .Config.Labels "vps-lab.owner"}}') == "$name" ]]
  [[ $(docker network inspect "$name" --format '{{.Internal}}') == true ]]
  [[ $(docker inspect "$name-target" --format '{{len .HostConfig.PortBindings}}') == 0 ]]
}
case "${1:?}" in
  create)
    docker pull --platform linux/amd64 ubuntu:24.04
    base=$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')
    [[ $base == *@sha256:* ]]
    printf '%s\n' "$base" > "$work/base-digest.txt"
    docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$base" -t "$name:fixture" "$root/tests/acceptance/phase-a/ssh-target"
    docker network create --internal "$name"
    docker run -d --name "$name-target" --label "vps-lab.owner=$name" --network "$name" --network-alias phase-a-target "$name:fixture"
    owned
    docker exec "$name-target" chmod 644 /etc/ssh/sshd_config
    ;;
  converge)
    owned
    mode=$(docker exec "$name-target" stat -c '%a' /etc/ssh/sshd_config)
    if [[ $mode != 600 ]]; then
      docker exec "$name-target" chmod 600 /etc/ssh/sshd_config
      echo 'configuration changed'
    else
      echo 'configuration unchanged'
    fi
    ;;
  verify)
    owned
    [[ $(docker exec "$name-target" stat -c '%a' /etc/ssh/sshd_config) == 600 ]]
    # This is an explicit idempotence probe, not a built-in Kitchen action.
    [[ $(bash "$root/scripts/kitchen-fixture.sh" converge) == 'configuration unchanged' ]]
    echo 'PASS explicit idempotence probe'
    bash "$root/scripts/phase-a-remote.sh"
    ;;
  destroy)
    if docker container inspect "$name-target" >/dev/null 2>&1; then
      owned
      docker rm -f "$name-target"
    fi
    if docker network inspect "$name" >/dev/null 2>&1; then docker network rm "$name"; fi
    if docker image inspect "$name:fixture" >/dev/null 2>&1; then docker image rm "$name:fixture"; fi
    ;;
  *) exit 1 ;;
esac
