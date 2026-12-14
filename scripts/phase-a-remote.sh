#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
platform=linux/amd64
mkdir -p "$root/artifacts"
out=$(mktemp -d "$root/artifacts/phase-a.remote.XXXXXXXX")
tmp=$(mktemp -d)
name="vps-phase-a-$(basename "$tmp" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
external=${VPS_LAB_EXTERNAL_TARGET:-}
if [[ -n $external ]]; then
  [[ $external =~ ^vps-(molecule|kitchen)-[a-z0-9]+$ ]]
  name=$external
fi
cleanup() {
  if [[ -z $external ]]; then
    docker rm -f "$name-target" >/dev/null 2>&1 || :
    docker network rm "$name" >/dev/null 2>&1 || :
    docker image rm "$name:fixture" >/dev/null 2>&1 || :
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
echo "Remote Phase A artifacts: $out"
mkdir -p "$tmp/stage" "$tmp/keys"
# Fetch exact immutable revisions into a disposable stage, without credentials.
fetch_profile() {
  local project=$1 revision=$2
  git init -q "$tmp/$project"
  git -C "$tmp/$project" fetch --quiet --depth 1 "https://github.com/dev-sec/$project.git" "$revision"
  [[ $(git -C "$tmp/$project" rev-parse FETCH_HEAD) == "$revision" ]]
  mkdir "$tmp/stage/$project"
  git -C "$tmp/$project" archive FETCH_HEAD | tar -x -C "$tmp/stage/$project"
  printf '%s %s\n' "$project" "$revision" >> "$out/devsec-revisions.txt"
}
fetch_profile linux-baseline a9e6ad61d819c248bc2400d7750b3e2632dd0db2
fetch_profile ssh-baseline 975dff3caa1e6d912ae52be1f82318c9e42bedfa
cp -R tests/acceptance/phase-a/devsec-wrapper "$tmp/stage/wrapper"
# Fixture OS is disposable. Resolve and record its base digest for this run.
if [[ -z $external ]]; then
  docker pull --platform "$platform" ubuntu:24.04 > "$out/fixture-pull.log" 2>&1
  base=$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')
  [[ $base == *@sha256:* ]]
  printf '%s\n' "$base" > "$out/fixture-base.txt"
  docker build --platform "$platform" --build-arg "BASE_IMAGE=$base" -t "$name:fixture" tests/acceptance/phase-a/ssh-target > "$out/fixture-build.log" 2>&1 || { tail -n 80 "$out/fixture-build.log"; exit 1; }
  docker network create --internal "$name" >/dev/null
  docker run -d --name "$name-target" --network "$name" --network-alias phase-a-target "$name:fixture" >/dev/null
else
  # Only the research-owned local fixture is accepted; never a remote server.
  [[ $(docker inspect "$name-target" --format '{{index .Config.Labels "vps-lab.owner"}}') == "$name" ]]
  [[ $(docker network inspect "$name" --format '{{.Internal}}') == true ]]
  [[ $(docker inspect "$name-target" --format '{{len .NetworkSettings.Networks}}') == 1 ]]
  [[ $(docker inspect "$name-target" --format '{{.HostConfig.NetworkMode}}') == "$name" ]]
  [[ $(docker inspect "$name-target" --format '{{len .HostConfig.PortBindings}}') == 0 ]]
  docker image inspect "$name:fixture" --format '{{.Id}}' > "$out/fixture-image.txt"
  cat "${VPS_LAB_RESEARCH_DIR:?}/base-digest.txt" > "$out/fixture-base.txt"
fi
ssh-keygen -q -t rsa -b 3072 -N '' -f "$tmp/keys/client"
docker exec -i "$name-target" sh -c 'install -d -m 700 -o audit -g audit /home/audit/.ssh; cat > /home/audit/.ssh/authorized_keys; chown audit:audit /home/audit/.ssh/authorized_keys; chmod 600 /home/audit/.ssh/authorized_keys' < "$tmp/keys/client.pub"
docker exec "$name-target" ssh-keygen -q -t rsa -b 3072 -N '' -f /etc/ssh/ssh_host_rsa_key
docker exec "$name-target" /usr/sbin/sshd -t
docker exec -d "$name-target" /usr/sbin/sshd -D -e
# Trust the fixture's host key from the authenticated Docker control plane, not a network keyscan.
docker exec "$name-target" cat /etc/ssh/ssh_host_rsa_key.pub | awk '{print "phase-a-target "$1" "$2}' > "$tmp/keys/known_hosts"
awk '{print "phase-a-target "$1" "$2}' "$tmp/keys/client.pub" > "$tmp/keys/wrong_hosts"
cat > "$tmp/keys/config.json" <<'JSON'
{"version":"1.2","credentials":{"ssh":{"fixture":{"host":"phase-a-target","user":"audit","key_files":["/keys/client"],"verify_host_key":true,"non_interactive":true,"ssh_config_file":["/keys/ssh_config"]}}}}
JSON
cat > "$tmp/keys/ssh_config" <<'CONFIG'
Host phase-a-target
  StrictHostKeyChecking yes
  GlobalKnownHostsFile /etc/ssh/ssh_known_hosts
  UserKnownHostsFile /dev/null
  IdentitiesOnly yes
CONFIG
docker pull --platform "$platform" "$image" > "$out/cinc-pull.log" 2>&1
run=(docker run --rm --platform "$platform" --user "$(id -u):$(id -g)" -e HOME=/tmp --cap-drop ALL --security-opt no-new-privileges --network "$name" -v "$tmp/keys:/keys:ro" -v "$out:/artifacts:rw")
# Resolve local dependency lock before enforcing read-only profile mounts.
docker run --rm --platform "$platform" --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$tmp/stage:/stage:rw" "$image" vendor /stage/wrapper > "$out/vendor.log" 2>&1 || { cat "$out/vendor.log"; exit 1; }
test -s "$tmp/stage/wrapper/inspec.lock"
cp "$tmp/stage/wrapper/inspec.lock" "$out/inspec.lock"
run+=(-v "$tmp/stage:/stage:ro")
# The mutation affects only this disposable fixture, never an external VPS.
for mode in devsec-ssh insecure-permissions wrong-host-key; do
  if [[ $mode == insecure-permissions ]]; then
    docker exec "$name-target" chmod 644 /etc/ssh/sshd_config
  elif [[ $mode == wrong-host-key ]]; then
    docker exec "$name-target" chmod 600 /etc/ssh/sshd_config
  fi
  known="$tmp/keys/known_hosts"
  [[ $mode != wrong-host-key ]] || known="$tmp/keys/wrong_hosts"
  code=0
  "${run[@]}" -v "$known:/etc/ssh/ssh_known_hosts:ro" "$image" exec /stage/wrapper -t ssh://fixture --config /keys/config.json --no-create-lockfile --reporter "json:/artifacts/$mode.json" > "$out/$mode.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$out/$mode.exit"
  printf '%s native exit: %s\n' "$mode" "$code"
  if [[ $mode == devsec-ssh && $code != 0 ]]; then tail -n 50 "$out/$mode.log"; fi
  if [[ $mode == wrong-host-key ]]; then tail -n 20 "$out/$mode.log"; fi
done
# No keys are mounted into the verifier. Only synthetic reports leave the run.
docker run --rm --platform "$platform" --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$out:/artifacts:ro" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-a/verify-remote.rb /artifacts
