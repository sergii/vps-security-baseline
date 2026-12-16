#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
mkdir -p artifacts
out=$(mktemp -d "$root/artifacts/phase-c.host.XXXXXXXX")
work=$(mktemp -d)
name="vps-c2-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
[[ $name =~ ^vps-c2-[a-z0-9]+$ ]]
cleanup() {
  local rc=0 v
  for v in hardened noncompliant; do
    if docker container inspect "$name-$v" >/dev/null 2>&1; then docker rm -f "$name-$v" >/dev/null || rc=1; fi
    if docker network inspect "$name-$v" >/dev/null 2>&1; then docker network rm "$name-$v" >/dev/null || rc=1; fi
  done
  if docker network inspect "$name-ipv6" >/dev/null 2>&1; then docker network rm "$name-ipv6" >/dev/null || rc=1; fi
  if docker image inspect "$name:fixture" >/dev/null 2>&1; then docker image rm "$name:fixture" >/dev/null || rc=1; fi
  return "$rc"
}
finish() { local rc=$?; cleanup || rc=1; rm -rf -- "$work"; exit "$rc"; }
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker pull --platform linux/amd64 ubuntu:24.04 > "$out/base-pull.log" 2>&1
base=$(docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}')
[[ $base == *@sha256:* ]]
echo "$base" > "$out/base-digest.txt"
docker build --platform linux/amd64 --build-arg "BASE_IMAGE=$base" -t "$name:fixture" tests/acceptance/phase-c/host-target > "$out/build.log" 2>&1 || { tail -n 50 "$out/build.log"; exit 1; }
docker pull --platform linux/amd64 "$image" > "$out/cinc-pull.log" 2>&1
for v in hardened noncompliant; do
  target="$name-$v"
  mkdir "$work/$v"
  docker network create --internal "$target" >/dev/null
  docker run -d --cap-add NET_ADMIN --name "$target" --network "$target" --network-alias phase-c-target "$name:fixture" >/dev/null
  [[ $(docker network inspect "$target" --format '{{.Internal}}') == true ]]
  [[ $(docker inspect "$target" --format '{{len .HostConfig.PortBindings}}') == 0 ]]
  ssh-keygen -q -t rsa -b 3072 -N '' -f "$work/$v/client"
  docker exec -i "$target" sh -c 'install -d -m 700 -o audit -g audit /home/audit/.ssh; cat > /home/audit/.ssh/authorized_keys; chown audit:audit /home/audit/.ssh/authorized_keys; chmod 600 /home/audit/.ssh/authorized_keys' < "$work/$v/client.pub"
  docker exec "$target" ssh-keygen -q -t rsa -b 3072 -N '' -f /etc/ssh/ssh_host_rsa_key
  docker exec "$target" cat /etc/ssh/ssh_host_rsa_key.pub | awk '{print "phase-c-target "$1" "$2}' > "$work/$v/known_hosts"
  cat > "$work/$v/config.json" <<'JSON'
{"version":"1.2","credentials":{"ssh":{"fixture":{"host":"phase-c-target","user":"audit","key_files":["/keys/client"],"verify_host_key":true,"non_interactive":true,"ssh_config_file":["/keys/ssh_config"]}}}}
JSON
  cat > "$work/$v/ssh_config" <<'CONFIG'
Host phase-c-target
  StrictHostKeyChecking yes
  GlobalKnownHostsFile /etc/ssh/ssh_known_hosts
  UserKnownHostsFile /dev/null
  IdentitiesOnly yes
CONFIG
  cat > "$work/$v/inputs.yml" <<'YAML'
ssh_contexts:
  - {user: audit, host: fixture, addr: "192.0.2.10", laddr: "192.0.2.20", lport: 22}
  - {user: root, host: fixture, addr: "192.0.2.11", laddr: "192.0.2.20", lport: 22}
YAML
  # The target is a throwaway container on an internal network. No usable
  # passwords, root credentials or public ports. Only the fixture configurer mutates it.
  cat <<'SSHD' | docker exec -i "$target" sh -c 'cat > /etc/ssh/sshd_config'
Port 22
HostKey /etc/ssh/ssh_host_rsa_key
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
UsePAM yes
AllowUsers audit
AuthorizedKeysFile .ssh/authorized_keys
Subsystem sftp internal-sftp
SSHD
  mode=600 periodic=1 bind=127.0.0.1
  if [[ $v == noncompliant ]]; then
    # Only a synthetic Match context gets the differing effective settings.
    cat <<'SSHD' | docker exec -i "$target" sh -c 'cat >> /etc/ssh/sshd_config'
Match Address 192.0.2.10
  PasswordAuthentication yes
Match Address 192.0.2.11
  PermitRootLogin prohibit-password
SSHD
    mode=644 periodic=0 bind=0.0.0.0
  fi
  docker exec "$target" chmod "$mode" /etc/ssh/sshd_config
  printf 'APT::Periodic::Update-Package-Lists "%s";\nAPT::Periodic::Unattended-Upgrade "%s";\n' "$periodic" "$periodic" | docker exec -i "$target" sh -c 'cat > /etc/apt/apt.conf.d/99-lab-periodic'
  cat <<'SUDO' | docker exec -i "$target" sh -c 'cat > /etc/sudoers.d/lab-audit; chmod 440 /etc/sudoers.d/lab-audit; visudo -cf /etc/sudoers.d/lab-audit'
audit ALL=(root) NOPASSWD: /usr/sbin/sshd -T, /usr/sbin/sshd -T -C user=audit\,host=fixture\,addr=192.0.2.10\,laddr=192.0.2.20\,lport=22, /usr/sbin/sshd -T -C user=root\,host=fixture\,addr=192.0.2.11\,laddr=192.0.2.20\,lport=22, /usr/local/sbin/lab-read firewall, /usr/local/sbin/lab-read postgres, /usr/local/sbin/lab-read redis
SUDO
  docker exec "$target" /usr/sbin/sshd -t
  docker exec -d "$target" /usr/sbin/sshd -D -e
  # Actual empty database services, no external network or published ports.
  docker exec "$target" sh -c 'pg_ctlcluster "$(ls /etc/postgresql)" main stop >/dev/null 2>&1 || true'
  docker exec "$target" sh -c 'set -eu; version=$(ls /etc/postgresql); conf="/etc/postgresql/$version/main/postgresql.conf"; test -f "$conf"; printf "\nlisten_addresses = '\''%s'\''\n" "$1" >> "$conf"; pg_ctlcluster "$version" main start' _ "$bind"
  docker exec "$target" install -d -m 755 -o redis -g redis /run/redis
  docker exec "$target" sh -c 'printf "\nbind %s\nprotected-mode yes\nunixsocket /run/redis/redis-server.sock\nunixsocketperm 700\nsave \"\"\nappendonly no\n" "$1" >> /etc/redis/redis.conf' _ "$bind"
  docker exec -d -u redis "$target" /usr/bin/redis-server /etc/redis/redis.conf --daemonize no
  # Observe an actual kernel ruleset in the target network namespace.
  policy=drop
  [[ $v != noncompliant ]] || policy=accept
  docker exec "$target" nft add table inet lab
  docker exec "$target" nft "add chain inet lab input { type filter hook input priority 0; policy $policy; }"
  docker exec "$target" nft add rule inet lab input iifname lo accept
  docker exec "$target" nft add rule inet lab input ct state established,related accept
  docker exec "$target" nft add rule inet lab input tcp dport 22 accept
  for i in {1..20}; do
    if docker exec "$target" ss -H -ltn | grep -q ':6379 '; then break; fi
    sleep 0.2
  done
  docker exec "$target" ss -H -ltn | grep -q ':6379 '
  # Exact grants work, unrelated root commands do not.
  docker exec -u audit "$target" sudo -n /usr/sbin/sshd -T >/dev/null
  for observation in firewall postgres redis; do
    docker exec -u audit "$target" sudo -n /usr/local/sbin/lab-read "$observation" >/dev/null
  done
  if docker exec -u audit "$target" sudo -n /usr/bin/id >/dev/null 2>&1 ||
     docker exec -u audit "$target" sudo -n /usr/local/sbin/lab-read postgres extra >/dev/null 2>&1; then
    echo 'Unexpected sudo authority'; exit 1
  fi
done
# Exercise production observation commands and candidate transport on the
# already isolated fixtures. No cloud credentials or public endpoints.
for v in hardened noncompliant; do
  target="$name-$v"
  cat <<'SUDO' | docker exec -i "$target" sh -c 'cat > /etc/sudoers.d/production-audit; chmod 440 /etc/sudoers.d/production-audit; visudo -cf /etc/sudoers.d/production-audit'
audit ALL=(root) NOPASSWD: /usr/sbin/nft -j list ruleset
audit ALL=(postgres) NOPASSWD: /usr/bin/psql -X -w -At -h /var/run/postgresql -p 5432 -d postgres -c SHOW listen_addresses
SUDO
done
ruby tests/acceptance/phase-c/production-host-transport.rb "$root" "$work" "$out" "$name"
ruby tests/acceptance/phase-c/production-host-audit.rb "$work" "$out" "$name"
ruby tests/acceptance/phase-c/production-host-package.rb "$root" "$work" "$out" "$name"
for v in hardened noncompliant; do
  docker exec "$name-$v" rm /etc/sudoers.d/production-audit
done
audit() {
  local v=$1 case_name=$2 code=0
  local target="$name-$v"
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --cap-drop ALL --security-opt no-new-privileges --network "$target" -v "$work/$v:/keys:ro" -v "$work/$v/known_hosts:/etc/ssh/ssh_known_hosts:ro" -v "$root/profiles/host:/profile:ro" -v "$out:/artifacts:rw" "$image" exec /profile -t ssh://fixture --config /keys/config.json --input-file /keys/inputs.yml --no-create-lockfile --reporter "json:/artifacts/$case_name.json" > "$out/$case_name.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$out/$case_name.exit"
  echo "$case_name native exit: $code"
}
for v in hardened noncompliant; do
  docker exec "$name-$v" /opt/lab-snapshot.sh > "$work/$v/before"
  audit "$v" "$v"
  docker exec "$name-$v" /opt/lab-snapshot.sh > "$work/$v/after"
  cmp "$work/$v/before" "$work/$v/after"
  echo "PASS $v scoped state unchanged"
done
# Remove only the exact grant, keep the actual SSH transport available.
docker exec "$name-hardened" rm /etc/sudoers.d/lab-audit
docker exec "$name-hardened" /opt/lab-snapshot.sh > "$work/hardened/before-denied"
audit hardened denied
docker exec "$name-hardened" /opt/lab-snapshot.sh > "$work/hardened/after-denied"
cmp "$work/hardened/before-denied" "$work/hardened/after-denied"
# Real transport outage: stop only the owned ephemeral target's SSH daemon
# while retaining the container's network identity and DNS resolution.
docker exec "$name-hardened" sh -c 'kill "$(cat /run/sshd.pid)"'
for i in {1..20}; do
  if ! docker exec "$name-hardened" ss -H -ltn | grep -q ':22 '; then break; fi
  sleep 0.2
done
if docker exec "$name-hardened" ss -H -ltn | grep -q ':22 '; then exit 1; fi
audit hardened outage
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$out:/artifacts:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/verify-host.rb /artifacts
# Reuse only the disposable hardened fixture after the original outage case.
# Its SSH daemon has stopped, so the previous port cannot satisfy the audit.
target="$name-hardened"
if docker exec "$target" ss -H -ltn | grep -q ':22 '; then exit 1; fi
docker exec "$target" sed -i 's/^Port 22$/Port 2222/' /etc/ssh/sshd_config
docker exec "$target" grep -qx 'Port 2222' /etc/ssh/sshd_config
cat <<'SUDO' | docker exec -i "$target" sh -c 'cat > /etc/sudoers.d/lab-audit; chmod 440 /etc/sudoers.d/lab-audit; visudo -cf /etc/sudoers.d/lab-audit'
audit ALL=(root) NOPASSWD: /usr/sbin/sshd -T, /usr/sbin/sshd -T -C user=audit\,host=fixture\,addr=192.0.2.10\,laddr=192.0.2.20\,lport=2222, /usr/sbin/sshd -T -C user=root\,host=fixture\,addr=192.0.2.11\,laddr=192.0.2.20\,lport=2222, /usr/sbin/nft -j list ruleset
audit ALL=(postgres) NOPASSWD: /usr/bin/psql -X -w -At -h /var/run/postgresql -p 5432 -d postgres -c SHOW listen_addresses
SUDO
docker exec "$target" nft add rule inet lab input tcp dport 2222 accept
docker exec "$target" /usr/sbin/sshd -t
docker exec -d "$target" /usr/sbin/sshd -D -e
for i in {1..30}; do
  if docker exec "$target" ss -H -ltn | grep -q ':2222 '; then break; fi
  sleep 0.2
done
docker exec "$target" ss -H -ltn | grep -q ':2222 '
if docker exec "$target" ss -H -ltn | grep -q ':22 '; then exit 1; fi
for v in hardened noncompliant; do
  # The wrong-key case still uses the other fixture's independently generated key.
  sed 's/^phase-c-target /[phase-c-target]:2222 /' "$work/$v/known_hosts" > "$work/$v/known_hosts.alt"
  mv "$work/$v/known_hosts.alt" "$work/$v/known_hosts"
done
sed 's/lport: 22}/lport: 2222}/g' "$work/hardened/inputs.yml" > "$work/hardened/inputs.alt.yml"
mv "$work/hardened/inputs.alt.yml" "$work/hardened/inputs.yml"
ruby tests/acceptance/phase-c/production-host-audit.rb "$work" "$out" "$name" alternate-port
# A separate internal dual-stack network for literal IPv6 SSH transport.
# No published ports, external endpoints or changes to the real host.
suffix=$(printf '%s' "$name" | sha256sum | cut -c1-10)
subnet="fd${suffix:0:2}:${suffix:2:4}:${suffix:6:4}::/64"
docker network create --internal --ipv6 --subnet "$subnet" "$name-ipv6" >/dev/null
docker network connect "$name-ipv6" "$target"
[[ $(docker network inspect "$name-ipv6" --format '{{.Internal}}') == true ]]
[[ $(docker network inspect "$name-ipv6" --format '{{.EnableIPv6}}') == true ]]
# IPv6 neighbor discovery must work inside this disposable target namespace.
docker exec "$target" nft add rule inet lab input icmpv6 type '{ nd-neighbor-solicit, nd-neighbor-advert }' accept
docker exec "$target" ss -H -ltn6 | grep -q ':2222 '
ruby tests/acceptance/phase-c/production-host-ipv6.rb "$root" "$work" "$out" "$name"
ruby tests/acceptance/production/metadata-ssh.rb "$root" "$work" "$out" "$name"
cleanup
echo 'PASS host fixture cleanup'
