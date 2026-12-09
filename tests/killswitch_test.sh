#!/usr/bin/env bash
# End-to-end test of the kill switch with a real WireGuard tunnel, inside throwaway network
# namespaces: no root needed and nothing on this machine's network changes.
# Needs: unshare, ip, wg, wg-quick, nft, python3, and the wireguard kernel module.
#
#   "vm"  (this script's namespace)  eth0 192.168.77.2 ── lan0 192.168.77.1  "net"
#   "net" plays the router, the internet (203.0.113.10) and the VPN server (198.51.100.1).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ${1:-} != --inside ]]; then
    exec unshare --user --map-root-user --net bash "$0" --inside
fi

umask 077
passed=0 failed=0
WORK=$(mktemp -d)

# ── network ──
ip link set lo up
unshare --net sleep infinity &          # holds the "net" namespace open
NET_PID=$!
sleep 0.2
N="nsenter --target $NET_PID --net"
ip link add eth0 type veth peer name lan0 netns "$NET_PID"
ip addr add 192.168.77.2/24 dev eth0 && ip link set eth0 up
ip route add default via 192.168.77.1
$N ip link set lo up
$N ip addr add 192.168.77.1/24 dev lan0 && $N ip link set lan0 up
$N ip addr add 198.51.100.1/32 dev lo    # VPN server
$N ip addr add 203.0.113.10/32 dev lo    # a website

# ── WireGuard server in "net" ──
wg genkey > "$WORK/srv.key"; wg pubkey < "$WORK/srv.key" > "$WORK/srv.pub"
wg genkey > "$WORK/vm.key";  wg pubkey < "$WORK/vm.key"  > "$WORK/vm.pub"
$N ip link add wg0 type wireguard
$N wg set wg0 private-key "$WORK/srv.key" listen-port 51820 peer "$(cat "$WORK/vm.pub")" allowed-ips 10.99.0.2/32
$N ip addr add 10.99.0.1/24 dev wg0 && $N ip link set wg0 up

# ── small TCP servers that answer with the address they see the client as ──
cat > "$WORK/echo.py" <<'EOF'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen()
while True:
    c, addr = s.accept(); c.sendall(addr[0].encode()); c.close()
EOF
$N python3 "$WORK/echo.py" 203.0.113.10 8000 &   # internet website
$N python3 "$WORK/echo.py" 192.168.77.1 8000 &   # something on the LAN
$N python3 "$WORK/echo.py" 192.168.77.1 53 &     # the router's DNS (TCP)
python3 "$WORK/echo.py" 0.0.0.0 8080 &           # the Lab Tunnel Manager page on the VM
python3 "$WORK/echo.py" 0.0.0.0 2222 &           # some other service on the VM (think SSH)
cat > "$WORK/udp-echo.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, addr = s.recvfrom(100); s.sendto(addr[0].encode(), addr)
EOF
$N python3 "$WORK/udp-echo.py" 203.0.113.10 67 &  # a server on the internet, on the DHCP port
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT
sleep 0.5

cat > "$WORK/probe.py" <<'EOF'
import socket, sys
host, port, mark = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 0
s = socket.socket(); s.settimeout(2)
if mark: s.setsockopt(socket.SOL_SOCKET, 36, mark)
try:
    s.connect((host, port)); print('OK', s.recv(100).decode())
except OSError as e:
    print('BLOCKED', e.strerror or e)
EOF
cat > "$WORK/udp-probe.py" <<'EOF'
import socket, sys
host, port, sport = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.bind(('0.0.0.0', sport))
try:
    s.sendto(b'hi', (host, port)); print('OK', s.recv(100).decode())
except OSError as e:
    print('BLOCKED', e.strerror or e)
EOF
# expect "what" OK|BLOCKED [seen-as] -- probe args...
expect() {
    local what=$1 want=$2 seen=${3:-}; shift 3; [[ ${1:-} == -- ]] && shift
    local got; got=$("$@")
    if [[ $got == "$want"* && ( -z $seen || $got == "OK $seen" ) ]]; then
        printf '  \033[32mpass\033[0m  %-58s %s\n' "$what" "$got"; passed=$((passed + 1))
    else
        printf '  \033[31mFAIL\033[0m  %-58s got: %s (wanted %s %s)\n' "$what" "$got" "$want" "$seen"; failed=$((failed + 1))
    fi
}
vm()  { python3 "$WORK/probe.py" "$@"; }
net() { $N python3 "$WORK/probe.py" "$@"; }

ltm() { python3 -c "import sys; sys.path.insert(0, '$HERE'); import lab_tunnel_manager as ltm; $1"; }
ltm "open('$WORK/ks.nft', 'w').write(ltm.killswitch_rules(8080, ['192.168.77.0/24']))"
ltm "open('$WORK/ks-strict.nft', 'w').write(ltm.killswitch_rules(8080, ['10.0.0.0/8']))"

echo "Without the kill switch (sanity check that the test can see a leak)"
expect "website reachable directly" OK 192.168.77.2 -- vm 203.0.113.10 8000

echo "Kill switch on, no tunnel"
nft -f "$WORK/ks.nft"
expect "website blocked" BLOCKED "" -- vm 203.0.113.10 8000
expect "LAN still reachable" OK 192.168.77.2 -- vm 192.168.77.1 8000
expect "router DNS blocked" BLOCKED "" -- vm 192.168.77.1 53
expect "marked traffic (VPN server lookups) allowed" OK 192.168.77.2 -- vm 203.0.113.10 8000 51820
expect "page reachable from allowed range" OK 192.168.77.1 -- net 192.168.77.2 8080
expect "UDP to port 67 on the internet blocked" BLOCKED "" -- python3 "$WORK/udp-probe.py" 203.0.113.10 67 40000
expect "DHCP (from client port 68) allowed" OK 192.168.77.2 -- python3 "$WORK/udp-probe.py" 203.0.113.10 67 68
ltm "assert ltm.killswitch_loaded(); print('  pass  killswitch_loaded() sees the rules')"

echo "Tunnel up (real wg-quick with the config Lab Tunnel Manager writes)"
# wg-quick sets DNS through resolvconf; a stand-in that accepts and ignores it
mkdir -p "$WORK/bin"; printf '#!/bin/sh\n[ "$1" = -a ] && cat >/dev/null\nexit 0\n' > "$WORK/bin/resolvconf"; chmod +x "$WORK/bin/resolvconf"
ltm "c, _ = ltm.parse_wg('''[Interface]
PrivateKey = $(cat "$WORK/vm.key")
Address = 10.99.0.2/32
DNS = 10.99.0.1
[Peer]
PublicKey = $(cat "$WORK/srv.pub")
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.test:51820
'''); open('$WORK/wg-labtunnel.conf', 'w').write(ltm.render_wg(c, endpoint_ip='198.51.100.1'))"
chmod 600 "$WORK/wg-labtunnel.conf"
PATH="$WORK/bin:$PATH" wg-quick up "$WORK/wg-labtunnel.conf" </dev/null 2>/dev/null
expect "website reached through the tunnel" OK 10.99.0.2 -- vm 203.0.113.10 8000
expect "LAN still direct" OK 192.168.77.2 -- vm 192.168.77.1 8000
expect "router DNS still blocked" BLOCKED "" -- vm 192.168.77.1 53
expect "page not reachable from the VPN side" BLOCKED "" -- net 10.99.0.2 8080
expect "other services not reachable from the VPN side" BLOCKED "" -- net 10.99.0.2 2222
expect "other services still reachable from the LAN" OK 192.168.77.1 -- net 192.168.77.2 2222
ltm "
assert ltm.link_exists(ltm.IFACE)
assert ltm.route_dev('1.1.1.1') == ltm.IFACE, ltm.route_dev('1.1.1.1')
assert ltm.handshake_age() is not None
ifaces, lan = ltm.list_interfaces(); assert lan == '192.168.77.2', lan
assert [i['name'] for i in ifaces if i['internet']] == [ltm.IFACE]
print('  pass  route, handshake and interface helpers see the tunnel')"

echo "VPN server stops answering"
$N ip link set wg0 down
expect "website blocked (no fallback to the LAN)" BLOCKED "" -- vm 203.0.113.10 8000
$N ip link set wg0 up

echo "Tunnel gone"
PATH="$WORK/bin:$PATH" wg-quick down "$WORK/wg-labtunnel.conf" </dev/null 2>/dev/null
expect "website blocked" BLOCKED "" -- vm 203.0.113.10 8000
expect "LAN still reachable" OK 192.168.77.2 -- vm 192.168.77.1 8000

echo "Allowed ranges for the page"
nft -f "$WORK/ks-strict.nft"
expect "page refused outside allowed ranges" BLOCKED "" -- net 192.168.77.2 8080
expect "loading the rules again replaces them" OK 192.168.77.2 -- vm 192.168.77.1 8000

echo "Kill switch turned off on the page"
ltm "open('$WORK/ks-off.nft', 'w').write(ltm.killswitch_rules(8080, ['10.0.0.0/8'], enabled=False))"
nft -f "$WORK/ks-off.nft"
expect "website reachable directly" OK 192.168.77.2 -- vm 203.0.113.10 8000
expect "page still refused outside allowed ranges" BLOCKED "" -- net 192.168.77.2 8080
ltm "assert ltm.killswitch_off_loaded() and not ltm.killswitch_loaded(); print('  pass  the off rules are recognised')"
nft -f "$WORK/ks-strict.nft"
expect "turned back on: website blocked again" BLOCKED "" -- vm 203.0.113.10 8000

echo "Kill switch flushed (rules gone, table still there)"
nft flush chain inet lab_tunnel_manager output
ltm "assert not ltm.killswitch_loaded(); print('  pass  killswitch_loaded() notices the missing rules')"
nft -f "$WORK/ks-strict.nft"
ltm "assert ltm.killswitch_loaded()"
nft flush chain inet lab_tunnel_manager forward
ltm "assert not ltm.killswitch_loaded(); print('  pass  killswitch_loaded() notices the missing rules for containers')"
nft -f "$WORK/ks-strict.nft"

echo "Kill switch removed"
nft delete table inet lab_tunnel_manager
ltm "assert not ltm.killswitch_loaded(); print('  pass  killswitch_loaded() notices it is gone')"
expect "website reachable directly again" OK 192.168.77.2 -- vm 203.0.113.10 8000

echo; echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]
