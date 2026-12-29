#!/bin/bash
# Functional test of Plane 1 in throwaway network namespaces. Run as root:
#   deploy/test-xdp.sh target/release/daedalus      (built with --features ebpf)
# Needs iproute2, curl, hping3, python3 and setpriv.
set -euo pipefail
bin=$(realpath "$1")
root=$(realpath "$(dirname "$0")/..")
dir=$(mktemp -d)
chmod 755 "$dir"
srv=ddl-srv-$$ cli=ddl-cli-$$
cleanup() {
    kill $(jobs -p) 2>/dev/null || true
    wait 2>/dev/null || true
    ip netns del $srv 2>/dev/null || true
    ip netns del $cli 2>/dev/null || true
    rm -rf "$dir"
}
trap cleanup EXIT
fail() { echo "FAIL: $1"; cat "$dir/log"; exit 1; }

ip netns add $srv
ip netns add $cli
ip link add ddl0 netns $srv type veth peer name ddl1 netns $cli
ip -n $srv addr add 10.99.0.1/24 dev ddl0
ip -n $srv addr add fd99::1/64 dev ddl0 nodad
for host in 2 3; do ip -n $cli addr add 10.99.0.$host/24 dev ddl1; done
ip -n $cli addr add fd99::2/64 dev ddl1 nodad
ip -n $srv link set lo up
ip -n $srv link set ddl0 up
ip -n $cli link set ddl1 up

mkdir "$dir/www" "$dir/logs"
echo backend > "$dir/www/index.html"
chown 65534 "$dir/logs"
ip netns exec $srv python3 -m http.server -b 127.0.0.1 -d "$dir/www" 8080 >/dev/null 2>&1 &
sed -e 's/0.0.0.0:8443/[::]:8443/' -e 's/^# interface = "eth0"/interface = "ddl0"/' \
    -e "s|/var/log/daedalus|$dir/logs|" "$root/config/daedalus.example.toml" > "$dir/config.toml"
grep -q '^interface = "ddl0"' "$dir/config.toml"
# Unprivileged user with exactly the capabilities granted by deploy/daedalus.service.
caps=+bpf,+perfmon,+net_admin
(cd "$dir" && NO_COLOR=1 DAEDALUS_CONFIG=config.toml DAEDALUS_HMAC_SECRET=$(printf '5a%.0s' {1..32}) \
    exec ip netns exec $srv setpriv --reuid 65534 --regid 65534 --clear-groups \
    --bounding-set=-all,$caps --inh-caps=-all,$caps --ambient-caps=-all,$caps \
    --no-new-privs "$bin" > "$dir/log" 2>&1) &
for _ in {1..50}; do grep -q 'ingress listener started' "$dir/log" && break; sleep 0.1; done
grep 'XDP program attached' "$dir/log" || fail "not attached"

get() { ip netns exec $cli curl -s -m 3 --interface "$1" "http://$2:8443/"; }
[[ $(get 10.99.0.2 10.99.0.1) == *backend* ]] || fail "IPv4 request"
[[ $(get fd99::2 '[fd99::1]') == *backend* ]] || fail "IPv6 request"
sleep 0.3
[[ $(grep -c '"from_ebpf":true' "$dir/logs/ttp_events.jsonl") == 2 ]] || fail "metadata not from eBPF"
grep -o '"tcp":{[^}]*}' "$dir/logs/ttp_events.jsonl"

ip netns exec $cli timeout 8 hping3 -q --flood -S -p 8443 -a 10.99.0.2 10.99.0.1 >/dev/null 2>&1 &
sleep 2
for _ in {1..10}; do
    [[ $(get 10.99.0.3 10.99.0.1) == *backend* ]] || fail "other clients suffer from the flood"
done
echo "other clients are served during the flood"
for _ in {1..14}; do grep 'SYN flood' "$dir/log" && break; sleep 1; done
grep -q 'SYN flood' "$dir/log" || fail "flood not dropped"
sleep 1
[[ $(get 10.99.0.2 10.99.0.1) == *backend* ]] || fail "source stays blocked after the flood"
pkill -TERM -f "^$bin" && sleep 1
ip -n $srv link show ddl0 | grep -q xdp && fail "program still attached after exit"
echo "PASS"
