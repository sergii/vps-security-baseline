#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
work=$(mktemp -d)
name="vps-c4-id-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
[[ $name =~ ^vps-c4-id-[a-z0-9]+$ ]]
pid=
cleanup() {
  local rc=0 v
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; pid=; fi
  for v in a b; do
    if docker container inspect "$name-$v" >/dev/null 2>&1; then docker rm -f "$name-$v" >/dev/null || rc=1; fi
    if docker network inspect "$name-$v" >/dev/null 2>&1; then docker network rm "$name-$v" >/dev/null || rc=1; fi
  done
  if docker image inspect "$name:fixture" >/dev/null 2>&1; then docker image rm "$name:fixture" >/dev/null || rc=1; fi
  return "$rc"
}
finish() { local rc=$?; cleanup || rc=1; rm -rf -- "$work"; exit "$rc"; }
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
docker pull --platform linux/amd64 ubuntu:24.04 >/dev/null
base=$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')
docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$base" -t "$name:fixture" tests/acceptance/phase-c/identity-target >/dev/null
docker pull --platform linux/amd64 "$image" >/dev/null
mkdir -p "$work/registry" "$work/results" artifacts
run=$(ruby -rsecurerandom -e 'print SecureRandom.hex(12)')
started=$(ruby -rtime -e 'puts Time.now.utc.iso8601(6)')
cases=tests/acceptance/phase-c/identity-cases.rb
for v in a b; do
  target="$name-$v"
  mkdir "$work/$v" "$work/$v-keys"
  docker network create --internal "$target" >/dev/null
  id=$(docker run -d --name "$target" --network "$target" "$name:fixture")
  [[ $(docker network inspect "$target" --format '{{.Internal}}') == true ]]
  [[ $(docker inspect "$target" --format '{{len .HostConfig.PortBindings}}') == 0 ]]
  ip=$(docker inspect "$target" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
  ssh-keygen -q -t rsa -b 3072 -N '' -f "$work/$v-keys/client"
  docker exec "$target" ssh-keygen -q -t rsa -b 3072 -N '' -f /etc/ssh/ssh_host_rsa_key
  docker exec "$target" cat /etc/ssh/ssh_host_rsa_key.pub | awk -v ip="$ip" '{print ip " " $1 " " $2}' > "$work/$v-keys/known_hosts"
  fingerprint=$(ssh-keygen -lf "$work/$v-keys/known_hosts" | awk '{print $2}')
  printf '%s\n' "$id" | docker exec -i "$target" sh -c 'cat >/etc/lab-instance-id; chmod 444 /etc/lab-instance-id'
  docker exec -i "$target" sh -c 'install -d -m 700 -o audit -g audit /home/audit/.ssh; cat >/home/audit/.ssh/authorized_keys; chown audit:audit /home/audit/.ssh/authorized_keys; chmod 600 /home/audit/.ssh/authorized_keys' < "$work/$v-keys/client.pub"
  cat <<'SSHD' | docker exec -i "$target" sh -c 'cat >/etc/ssh/sshd_config'
Port 22
HostKey /etc/ssh/ssh_host_rsa_key
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM yes
AllowUsers audit
AuthorizedKeysFile .ssh/authorized_keys
SSHD
  mode=600
  if [[ $v == b ]]; then
    mode=644
    # An extra harmless SSH listener on the private fixture only.
    docker exec "$target" sh -c 'printf "\nPort 18081\n" >> /etc/ssh/sshd_config'
  fi
  docker exec "$target" chmod "$mode" /etc/ssh/sshd_config
  docker exec "$target" /usr/sbin/sshd -t
  docker exec -d "$target" /usr/sbin/sshd -D -e
  server=101
  [[ $v != b ]] || server=102
  ruby "$cases" descriptor "$work/$v" "$id" "$ip" "$fingerprint" "$server" "$run" "$started"
  ruby -rjson -e 'puts JSON.generate(server_id:Integer(ARGV[0]),private_ipv4:ARGV[1],guard_attached:ARGV[0]=="101")' "$server" "$ip" > "$work/registry/$server.json"
done
# The registry represents trusted fixture provisioning records, not real cloud data.
python3 - "$work/registry" "$work/port" <<'PY' &
import http.server, functools, sys
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
with open(sys.argv[2], 'w') as f:
    f.write(str(server.server_port))
server.serve_forever()
PY
pid=$!
for i in {1..50}; do [[ ! -s $work/port ]] || break; kill -0 "$pid"; sleep 0.1; done
test -s "$work/port"
for v in a b; do
  target="$name-$v"
  ip=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["private_ipv4"]' "$work/$v/descriptor.json")
  fingerprint=$(ssh-keygen -lf "$work/$v-keys/known_hosts" | awk '{print $2}')
  # The private key and trusted known_hosts are mounted read-only into a
  # separate ephemeral client attached to only the selected network.
  observed=$(docker run --rm --network "$target" -v "$work/$v-keys:/keys:ro" "$name:fixture" ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/keys/known_hosts -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i /keys/client "audit@$ip" cat /etc/lab-instance-id)
  ruby "$cases" observe "$work/$v" ssh "$ip" "$fingerprint" "$observed"
  docker inspect "$target" | ruby "$cases" observe "$work/$v" docker "$target"
  ruby "$cases" observe "$work/$v" provider "$(cat "$work/port")"
  docker run --rm --network "$target" "$name:fixture" nmap -n -Pn -sT --max-retries 1 --host-timeout 10s -p 22,18081 -oX - "$ip" > "$work/$v.xml"
  ruby "$cases" observe "$work/$v" network "$work/$v.xml"
done
# Run the actual Cinc SSH profile with strict transport and an identity gate
# in the same native report as the policy observation.
bound_audit() {
  local v=$1 destination=$2 expected=$3 code=0
  local target="$name-$v" ip
  ip=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["private_ipv4"]' "$work/$v/descriptor.json")
  ruby -rjson -e 'puts JSON.generate(version:"1.2",credentials:{ssh:{fixture:{host:ARGV[0],user:"audit",key_files:["/keys/client"],verify_host_key:true,non_interactive:true,ssh_config_file:["/keys/ssh_config"]}}})' "$ip" > "$work/$v-keys/config.json"
  cat > "$work/$v-keys/ssh_config" <<'CONFIG'
Host *
  StrictHostKeyChecking yes
  GlobalKnownHostsFile /etc/ssh/ssh_known_hosts
  UserKnownHostsFile /dev/null
  IdentitiesOnly yes
CONFIG
  printf 'expected_instance_id: "%s"\n' "$expected" > "$work/$v-keys/inputs.yml"
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --cap-drop ALL --security-opt no-new-privileges --network "$target" -v "$work/$v-keys:/keys:ro" -v "$work/$v-keys/known_hosts:/etc/ssh/ssh_known_hosts:ro" -v "$root/profiles/bound-host:/profile:ro" -v "$destination:/artifacts:rw" "$image" exec /profile -t ssh://fixture --config /keys/config.json --input-file /keys/inputs.yml --no-create-lockfile --reporter json:/artifacts/host.json > "$destination/host.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$destination/host.exit"
  ruby tests/acceptance/phase-c/identity-reports.rb seal "$destination"
}
for v in a b; do
  expected=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["instance_id"]' "$work/$v/descriptor.json")
  bound_audit "$v" "$work/$v" "$expected"
done
mkdir "$work/wrong-instance"
cp "$work/a/descriptor.json" "$work/a/ssh.json" "$work/wrong-instance/"
expected=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["instance_id"]' "$work/b/descriptor.json")
bound_audit a "$work/wrong-instance" "$expected"
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$work:/work:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/identity-reports.rb verify /work /work/results

# Local Cinc stages receive only projected facts, no socket or credentials.
# Reuse the same canonical identity and strict JSON library sources.
mkdir -p "$work/observation-profile"
cp -R "$root/profiles/bound-observation/." "$work/observation-profile/"
cp "$root/profiles/identity/libraries/"{identity_contract,strict_json}.rb "$work/observation-profile/libraries/"
for v in a b; do
  for layer in docker provider network; do
    mkdir "$work/$v-$layer-input"
    cp "$work/$v/descriptor.json" "$work/$v/$layer.policy.json" "$work/$v-$layer-input/"
    printf 'observation_layer: "%s"\n' "$layer" > "$work/$v-$layer-input/inputs.yml"
    code=0
    docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$work/$v-$layer-input:/fixture:ro" -v "$work/observation-profile:/profile:ro" -v "$work/$v:/artifacts:rw" "$image" exec /profile -t local:// --input-file /fixture/inputs.yml --no-create-lockfile --reporter "json:/artifacts/$layer.json.report" > "$work/$v/$layer.report.log" 2>&1 || code=$?
    printf '%s\n' "$code" > "$work/$v/$layer.exit"
    ruby tests/acceptance/phase-c/identity-all-stages.rb seal "$work/$v" "$layer"
  done
done
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$work:/work:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/identity-all-stages.rb verify /work /work/results

# Actual wrong-key attempt: retain target A and its client identity, replace
# only the independently provisioned host-key expectation with target B's key.
ip=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["private_ipv4"]' "$work/a/descriptor.json")
awk -v ip="$ip" '{print ip " " $2 " " $3}' "$work/b-keys/known_hosts" > "$work/a-keys/wrong_hosts"
if docker run --rm --network "$name-a" -v "$work/a-keys:/keys:ro" "$name:fixture" ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/keys/wrong_hosts -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i /keys/client "audit@$ip" cat /etc/lab-instance-id > "$work/wrong-key.log" 2>&1; then
  echo 'Unexpected acceptance of incorrect SSH host key'; exit 1
fi
grep -qi 'host key verification failed' "$work/wrong-key.log"
ruby -rjson -rtime -e 'd=JSON.parse(File.read(ARGV[0])); puts JSON.generate(run_id:d["run_id"],layer:"ssh",collected_at:Time.now.utc.iso8601(6),status:"error",facts:{})' "$work/a/descriptor.json" > "$work/wrong-key.json"
ruby "$cases" generate "$work"
for scenario in matching other-ssh other-docker other-provider other-network missing stale wrong-run wrong-key invalid-descriptor mixed; do
  code=0
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$work/$scenario:/fixture:ro" -v "$root/profiles/identity:/profile:ro" -v "$work/results:/artifacts:rw" "$image" exec /profile -t local:// --no-create-lockfile --reporter "json:/artifacts/$scenario.json" > "$work/results/$scenario.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$work/results/$scenario.exit"
done
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$work/results:/artifacts:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/"$cases" verify /artifacts
cleanup
for v in a b; do
  if docker container inspect "$name-$v" >/dev/null 2>&1 || docker network inspect "$name-$v" >/dev/null 2>&1; then exit 1; fi
done
out=$(mktemp -d "$root/artifacts/phase-c.identity.XXXXXXXX")
cp "$work/results/"*.summary.json "$out/"
echo 'PASS identity fixture cleanup'
