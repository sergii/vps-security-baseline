#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
image=$(<runtime/cinc-image.txt)
[[ $image =~ ^cincproject/auditor@sha256:[a-f0-9]{64}$ ]]
work=$(mktemp -d)
pid=
cleanup() { if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$work/results" artifacts
ruby tests/acceptance/phase-c/strict-json-runtime.rb
docker pull --platform linux/amd64 "$image" > "$work/results/cinc-pull.log" 2>&1
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/strict-json-runtime.rb
export C3_CANARY="fixture-only-$(ruby -rsecurerandom -e 'print SecureRandom.hex(24)')"
python3 tests/acceptance/phase-c/collector-fixture.py "$work/api-port" > "$work/server.log" 2>&1 &
pid=$!
for i in {1..50}; do [[ ! -s $work/api-port ]] || break; kill -0 "$pid"; sleep 0.1; done
test -s "$work/api-port"
# Prepare the independent run descriptor before issuing either scan.
ruby tests/acceptance/phase-c/collector-cases.rb prepare "$work"
# Scan only this runner's loopback addresses, two fixed harmless ports.
nmap -n -Pn -sT --max-retries 1 --host-timeout 15s -p 18080,18081 -oX "$work/ipv4.xml" 127.0.0.1 > "$work/ipv4.log"
ruby -rtime -e 'puts Time.now.utc.iso8601(6)' > "$work/ipv4.time"
nmap -6 -n -Pn -sT --max-retries 1 --host-timeout 15s -p 18080,18081 -oX "$work/ipv6.xml" ::1 > "$work/ipv6.log"
ruby -rtime -e 'puts Time.now.utc.iso8601(6)' > "$work/ipv6.time"
ruby tests/acceptance/phase-c/collector-cases.rb generate "$work" "$(cat "$work/api-port")"
for name in healthy exposed filtered mixed stale wrong-target wrong-run missing-token denied missing-file unavailable malformed unbound omitted detached pending wrong-provider bad-time wrong-context-run duplicate-field duplicate-nested duplicate-provider wrong-scan-scope scan-error live; do
  for layer in provider ipv4 ipv6; do
    for suffix in context.json json; do
      if [[ -f "$work/$name/$layer.$suffix" ]]; then
        cp "$work/$name/$layer.$suffix" "$work/results/$name.$layer.$([[ $suffix == json ]] && echo facts.json || echo context.json)"
      fi
    done
  done
  code=0
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$work/$name:/fixture:ro" -v "$root/profiles/cloud-network:/profile:ro" -v "$work/results:/artifacts:rw" "$image" exec /profile -t local:// --no-create-lockfile --reporter "json:/artifacts/$name.json" > "$work/results/$name.log" 2>&1 || code=$?
  printf '%s\n' "$code" > "$work/results/$name.exit"
done
# Canary never appears in arguments, output, or upload paths.
scan() {
  ruby -e 'marker = ENV.fetch("C3_CANARY"); abort "canary detected; publication blocked" if Dir.glob(File.join(ARGV.fetch(0), "**", "*")).any? { |p| File.file?(p) && File.binread(p).include?(marker) }' "$work/results"
}
scan
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp --network none --cap-drop ALL --security-opt no-new-privileges -v "$root:/repo:ro" -v "$work/results:/artifacts:rw" --entrypoint /opt/cinc-auditor/embedded/bin/ruby "$image" /repo/tests/acceptance/phase-c/collector-cases.rb verify /artifacts
scan
out=$(mktemp -d "$root/artifacts/phase-c.collectors.XXXXXXXX")
cp "$work/results/"* "$out/"
echo 'PASS collector canary absent from all published artifacts'
