#!/usr/bin/env bash
# Full-system test on real Ubuntu: runs install.sh in a container that boots systemd, connects to a
# real WireGuard server in a second container, then breaks things and checks Lab Tunnel Manager recovers.
#
#   tests/ubuntu_test.sh [ubuntu:24.04]
#
# Needs Docker. The "VM" container runs privileged (systemd needs it), which means it sees the
# host's real /sys and /proc/sys. Every unit that could act on the host through them is masked
# (sysctl, clock, udev and udev-trigger, kernel modules, binfmt), and nothing installs udev.
# WARNING: never let udev run in these containers. `udevadm trigger` there replays device events
# on the HOST, which on some hosts restarts docker.service (and every other container with it).
# All network changes stay inside the containers' own network namespaces. Containers are removed
# at the end; the test images are kept to make the next run faster.
set -euo pipefail
IMAGE=${1:-ubuntu:24.04}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAG=ltm-test-$(echo "$IMAGE" | tr ':.' '--')
NET=$TAG-net VM=$TAG-vm SRV=$TAG-srv
WORK=
passed=0 failed=0

cleanup() { [[ -n $WORK ]] && rm -rf "$WORK"; docker rm -f "$VM" "$SRV" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
WORK=$(mktemp -d)

ok()   { printf '  \033[32mpass\033[0m  %s\n' "$*"; passed=$((passed + 1)); }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; failed=$((failed + 1)); }
step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
vm()   { docker exec "$VM" bash -c "$*"; }
srv()  { docker exec "$SRV" bash -c "$*"; }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
# wait_for "what" seconds command...: retry until the command succeeds
wait_for() {
    local what=$1 secs=$2; shift 2
    for ((i = 0; i < secs; i++)); do "$@" >/dev/null 2>&1 && { ok "$what (${i}s)"; return; }; sleep 1; done
    bad "$what (gave up after ${secs}s)"
}
# st 'python expression on s' : evaluate against /api/status inside the VM
st() { vm "python3 /root/api.py status" | python3 -c "import json, sys; s = json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }
show() { vm "python3 /root/api.py status" | python3 -c "
import json, sys; s = json.load(sys.stdin); r = s['result'] or {}
print('    level:', r.get('level'), '| active:', s['active'], '| public:', r.get('publicIp'))
for c in r.get('checks', []): print('     ', c['level'], c['name'], '-', c['text'])"; }

step "Images ($IMAGE)"
docker build -q -t "$TAG-vm" - >/dev/null <<EOF
FROM $IMAGE
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus python3 iproute2 curl ca-certificates >/dev/null \
 && (apt-get install -y -qq --no-install-recommends systemd-resolved >/dev/null 2>&1 || true) \
 && systemctl mask systemd-sysctl.service systemd-timesyncd.service systemd-udevd.service \
      systemd-udevd-control.socket systemd-udevd-kernel.socket systemd-udev-trigger.service \
      systemd-udev-settle.service systemd-modules-load.service \
      systemd-remount-fs.service systemd-binfmt.service proc-sys-fs-binfmt_misc.automount \
      getty.target console-getty.service systemd-firstboot.service systemd-hwdb-update.service \
      apparmor.service systemd-networkd-wait-online.service >/dev/null 2>&1; \
    systemctl enable systemd-resolved >/dev/null 2>&1; true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
docker build -q -t "$TAG-srv" - >/dev/null <<EOF
FROM $IMAGE
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends wireguard-tools nftables iproute2 >/dev/null
CMD ["sleep", "infinity"]
EOF
if docker run --rm "$TAG-vm" sh -c 'test -e /lib/systemd/systemd-udevd || test -e /usr/lib/systemd/systemd-udevd'; then
    echo "udev is installed in the test image; refusing to boot it privileged (see the warning at the top)."; exit 1
fi
ok "built $TAG-vm and $TAG-srv"

step "Containers"
docker network create "$NET" >/dev/null
docker run -d --name "$SRV" --network "$NET" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 "$TAG-srv" >/dev/null
docker run -d --name "$VM" --network "$NET" --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$TAG-vm" >/dev/null
SRV_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$SRV")
VM_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$VM")
wait_for "systemd booted in the VM" 60 vm 'systemctl is-system-running --wait 2>/dev/null | grep -qE "running|degraded"'
vm 'systemctl --failed --no-legend' | sed 's/^/    failed unit: /' || true

# WireGuard server that forwards the VM's traffic to the internet
srv 'umask 077; wg genkey > /srv.key && wg pubkey < /srv.key > /srv.pub && wg genkey > /bad.key
     ip link add wg0 type wireguard && ip addr add 10.99.0.1/24 dev wg0
     wg set wg0 private-key /srv.key listen-port 51820 && ip link set wg0 up
     nft add table ip nat && nft add chain ip nat post "{ type nat hook postrouting priority 100; }"
     nft add rule ip nat post oifname eth0 masquerade'
ok "WireGuard server at $SRV_IP:51820"

step "Install (exactly as a person would: answers typed on stdin)"
docker cp "$HERE" "$VM:/root/lab-tunnel-manager" >/dev/null
# port: Enter (8080) · allowed ranges · password twice
if printf '\n172.16.0.0/12\ntestpass123\ntestpass123\n' | docker exec -i "$VM" bash /root/lab-tunnel-manager/install.sh > $WORK/install.log 2>&1; then
    ok "install.sh finished"
else
    bad "install.sh failed"; tail -20 $WORK/install.log; exit 1
fi
grep -E '^OK:|http://' $WORK/install.log | sed 's/^/    /'
check "kill switch unit active" vm 'systemctl is-active lab-tunnel-manager-killswitch'
check "service active" vm 'systemctl is-active lab-tunnel-manager'
check "nft table loaded" vm 'nft list table inet lab_tunnel_manager'
check "settings are private (0600)" vm '[ "$(stat -c %a /etc/lab-tunnel-manager/settings.json)" = 600 ]'
check "internet blocked with no VPN" bash -c "! docker exec $VM curl -s -m 5 https://1.1.1.1/cdn-cgi/trace"
check "page reachable from the host (allowed range)" curl -sf -m 5 "http://$VM_IP:8080/healthz"

cat > $WORK/api.py <<'EOF'
import http.cookiejar, json, sys, urllib.request
jar = http.cookiejar.LWPCookieJar('/root/cookies')
try:
    jar.load(ignore_discard=True)
except OSError:
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def call(path, body=None):
    req = urllib.request.Request('http://127.0.0.1:8080' + path, method='POST' if body is not None else 'GET',
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={'Content-Type': 'application/json'})
    try:
        with opener.open(req, timeout=120) as r:
            out = json.load(r)
    except urllib.error.HTTPError as e:
        out = json.load(e)
    jar.save(ignore_discard=True)
    return out
cmd = sys.argv[1]
if cmd == 'login':
    out = call('/api/login', {'password': sys.argv[2]})
elif cmd == 'status':
    out = call('/api/status')
elif cmd == 'check':
    out = call('/api/check', {})
elif cmd == 'add':
    out = call('/api/vpn/add', {'name': sys.argv[2], 'config': open(sys.argv[3]).read(), 'connect': sys.argv[4] == '1'})
    out.pop('status', None)
elif cmd == 'edit':
    out = call('/api/vpn/add', {'replace': sys.argv[2], 'name': sys.argv[3], 'config': open(sys.argv[4]).read() if len(sys.argv) > 4 else ''})
    out.pop('status', None)
elif cmd == 'connect':
    out = call('/api/connect', {'id': sys.argv[2]})
elif cmd == 'disconnect':
    out = call('/api/disconnect', {})
elif cmd == 'remove':
    out = call('/api/vpn/remove', {'id': sys.argv[2]})
print(json.dumps(out))
EOF
docker cp $WORK/api.py "$VM:/root/api.py" >/dev/null
check "login" vm 'python3 /root/api.py login testpass123 | grep -q "\"ok\": true"'
check "wrong password refused" vm 'python3 /root/api.py login nope | grep -q "Wrong password"'
vm 'python3 /root/api.py login testpass123' >/dev/null
# The test's two exits go out through the same host, so the "home IP" can't differ: use a fake one.
vm "python3 -c \"import json; p='/etc/lab-tunnel-manager/settings.json'; s=json.load(open(p)); s['home_ip']='192.0.2.45'; json.dump(s, open(p,'w'))\" && systemctl restart lab-tunnel-manager"
wait_for "service back after restart" 30 vm 'python3 /root/api.py status | grep -q "\"version\""'

step "Add a VPN and connect"
srv "wg set wg0 peer \$(wg genkey | tee /vmkey | wg pubkey) allowed-ips 10.99.0.2/32"
docker exec "$SRV" cat /vmkey > $WORK/vm.key
SRV_PUB=$(docker exec "$SRV" cat /srv.pub)
BAD_PUB=$(docker exec "$SRV" bash -c 'wg pubkey < /bad.key')
cat > $WORK/good.conf <<EOF
[Interface]
PrivateKey = $(cat $WORK/vm.key)
Address = 10.99.0.2/32
DNS = 1.1.1.1
PostUp = echo this must be removed

[Peer]
PublicKey = $SRV_PUB
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = $SRV_IP:51820
EOF
sed "s|$SRV_PUB|$BAD_PUB|" $WORK/good.conf > $WORK/bad.conf
docker cp $WORK/good.conf "$VM:/root/good.conf" >/dev/null
docker cp $WORK/bad.conf "$VM:/root/bad.conf" >/dev/null
out=$(vm 'python3 /root/api.py add "Home Server" /root/good.conf 1')
echo "    $out" | cut -c1-220
check "added, PostUp removed, no connect error" grep -q '"connectError": null' <<<"$out"
check "removed-scripts note" grep -q 'PostUp' <<<"$out"
check "wg-quick@wg-labtunnel active and enabled" vm 'systemctl is-active wg-quick@wg-labtunnel && systemctl is-enabled wg-quick@wg-labtunnel'
check "handshake with the server" vm '[ "$(wg show wg-labtunnel latest-handshakes | cut -f2)" -gt 0 ]'
check "internet works through the tunnel" vm 'curl -sf -m 10 https://1.1.1.1/cdn-cgi/trace'
check "server sees the VM's traffic" srv '[ "$(wg show wg0 transfer | cut -f2)" -gt 1000 ]'
wait_for "status: protected" 30 st "s['result'] and s['result']['level'] == 'ok'"
show

step "The VPN provider refuses HTTPS to public DNS servers (some do, to stop DNS-over-HTTPS)"
srv 'nft add table ip blockdoh && nft add chain ip blockdoh refuse443 "{ type filter hook forward priority 0; }"
     nft add rule ip blockdoh refuse443 ip daddr "{ 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4 }" tcp dport 443 reject with tcp reset'
check "1.1.1.1 is refused through the tunnel" bash -c "! docker exec $VM curl -s -m 5 https://1.1.1.1/cdn-cgi/trace"
check "other sites still work" vm 'curl -sf -m 10 https://cloudflare.com/cdn-cgi/trace'
vm 'python3 /root/api.py check' >/dev/null
check "still protected: another service tells the public IP" st "s['result']['level'] == 'ok' and s['result']['publicIp'] and [c['how'] for c in s['result']['checks'] if c['id'] == 'ip'] != ['1.1.1.1/cdn-cgi/trace']"
out=$(vm 'python3 /root/api.py connect home-server')
check "reconnecting works (no false 'no internet traffic')" bash -c '! grep -q "\"error\"" <<<"$1"' _ "$out"
check "protected after reconnecting" st "s['result']['level'] == 'ok' and s['events'][0]['text'].startswith('Reconnected to')"
show
srv 'nft delete table ip blockdoh'
check "1.1.1.1 reachable again" vm 'curl -sf -m 10 https://1.1.1.1/cdn-cgi/trace'

step "Break things"
vm 'ip link delete wg-labtunnel'
wait_for "tunnel gone noticed (no connection, not a leak)" 20 st "s['result']['level'] == 'down'"
check "internet blocked while the tunnel is gone" bash -c "! docker exec $VM curl -s -m 5 https://1.1.1.1/cdn-cgi/trace"
wait_for "reconnected by itself" 200 st "s['result']['level'] == 'ok'"

vm 'nft delete table inet lab_tunnel_manager'
wait_for "deleted kill switch restored" 15 vm 'nft list table inet lab_tunnel_manager'
vm 'nft flush chain inet lab_tunnel_manager forward'
wait_for "flushed rules for containers restored" 15 vm 'nft list chain inet lab_tunnel_manager forward | grep -q admin-prohibited'

vm 'kill -9 $(systemctl show -p MainPID --value lab-tunnel-manager)'
check "tunnel stays up while the service is down" vm 'curl -sf -m 10 https://1.1.1.1/cdn-cgi/trace'
wait_for "systemd restarted the killed service" 30 vm 'python3 /root/api.py status | grep -q "\"version\""'

step "Switch to a VPN whose server key is wrong (must go back)"
out=$(vm 'python3 /root/api.py add "Bad Key" /root/bad.conf 0')
check "added second VPN" grep -q '"id": "bad-key"' <<<"$out"
out=$(vm 'python3 /root/api.py connect bad-key')
echo "    ${out:0:220}"
check "error says it went back" grep -q 'Went back to Home Server' <<<"$out"
check "still on Home Server" st "s['active'] == 'home-server'"
check "internet still works after going back" vm 'curl -sf -m 10 https://1.1.1.1/cdn-cgi/trace'

step "Give the VPN in use a broken config (must keep the old one)"
out=$(vm 'python3 /root/api.py edit home-server "Home Server" /root/bad.conf')
echo "    ${out:0:220}"
check "error says the saved config was not changed" grep -q 'not changed' <<<"$out"
check "stored config still has the right server key" vm "grep -q '$SRV_PUB' /etc/lab-tunnel-manager/vpns/home-server.conf"
check "internet still works" vm 'curl -sf -m 10 https://1.1.1.1/cdn-cgi/trace'
out=$(vm 'python3 /root/api.py edit home-server "Home"')
check "rename only" st "[v['name'] for v in s['vpns'] if v['id'] == 'home-server'] == ['Home']"
vm 'python3 /root/api.py edit home-server "Home Server"' >/dev/null

step "Reboot"
docker restart "$VM" >/dev/null
wait_for "systemd booted again" 60 vm 'systemctl is-system-running --wait 2>/dev/null | grep -qE "running|degraded"'
check "kill switch loaded at boot" vm 'nft list table inet lab_tunnel_manager'
check "tunnel up at boot" vm 'systemctl is-active wg-quick@wg-labtunnel'
wait_for "service up at boot" 30 vm 'curl -sf http://127.0.0.1:8080/healthz'
vm 'python3 /root/api.py login testpass123' >/dev/null
wait_for "protected after reboot" 60 st "s['result'] and s['result']['level'] == 'ok'"
check "service found the tunnel already up (no reconnect at boot)" vm 'journalctl -b -u lab-tunnel-manager -o cat --no-pager | grep -q "already up"'
show

step "Upgrade"
check "install.sh refuses and points to upgrade.sh" bash -c "docker exec $VM bash /root/lab-tunnel-manager/install.sh </dev/null 2>&1 | grep -q upgrade.sh"
ifindex=$(vm 'cat /sys/class/net/wg-labtunnel/ifindex')
check "upgrade.sh (same version: a repair)" vm 'bash /root/lab-tunnel-manager/upgrade.sh'
check "no leftovers in /opt" bash -c "! docker exec $VM ls -d /opt/lab-tunnel-manager.new /opt/lab-tunnel-manager.rollback 2>/dev/null | grep -q ."
check "the tunnel was not restarted" vm "[ \"\$(cat /sys/class/net/wg-labtunnel/ifindex)\" = $ifindex ]"
vm 'python3 /root/api.py login testpass123' >/dev/null
wait_for "protected after the upgrade" 60 st "s['result'] and s['result']['level'] == 'ok'"
vm "python3 -c \"import json; p='/etc/lab-tunnel-manager/settings.json'; s=json.load(open(p)); s['allowed']=['not-a-range']; json.dump(s, open(p+'.bad','w'))\" && cp /etc/lab-tunnel-manager/settings.json /root/settings.good && mv /etc/lab-tunnel-manager/settings.json.bad /etc/lab-tunnel-manager/settings.json"
check "upgrade.sh refuses broken settings and changes nothing" bash -c "! docker exec $VM bash /root/lab-tunnel-manager/upgrade.sh >/dev/null 2>&1"
vm 'cp /root/settings.good /etc/lab-tunnel-manager/settings.json'
check "service still running after the refused upgrade" vm 'systemctl is-active lab-tunnel-manager'

step "Disconnect, and remove the VPN in use"
# Docker's built-in DNS (127.0.0.11) answers from outside this container, so around its kill switch.
# Use a DNS server on the internet, like a real VM does: then lookups without a VPN meet the kill switch.
vm 'echo "nameserver 9.9.9.9" > /etc/resolv.conf'
out=$(vm 'python3 /root/api.py disconnect')
check "disconnected: no VPN" st "s['active'] is None and s['result']['level'] == 'none'"
check "tunnel unit disabled" bash -c "! docker exec $VM systemctl is-enabled wg-quick@wg-labtunnel"
check "internet blocked without a VPN" bash -c "! docker exec $VM curl -s -m 5 https://1.1.1.1/cdn-cgi/trace"
vm 'python3 /root/api.py connect home-server' >/dev/null
check "connected again" st "s['active'] == 'home-server'"
out=$(vm 'python3 /root/api.py remove home-server')
check "removing the VPN in use disconnects it" st "s['active'] is None and 'home-server' not in [v['id'] for v in s['vpns']]"
check "no tunnel left" bash -c "! docker exec $VM ip link show wg-labtunnel"

step "Journal"
vm 'journalctl -u lab-tunnel-manager -o cat --no-pager -p warning | tail -8' | sed 's/^/    /'
check "no Python tracebacks in the log" bash -c "! docker exec $VM journalctl -u lab-tunnel-manager --no-pager | grep -q Traceback"
check "no stray systemd notifications from child processes" bash -c "! docker exec $VM journalctl -u lab-tunnel-manager --no-pager | grep -q 'reception only permitted'"

step "Uninstall"
check "uninstall.sh (the installed copy)" vm '/opt/lab-tunnel-manager/uninstall.sh --yes'
check "kill switch removed" bash -c "! docker exec $VM nft list table inet lab_tunnel_manager"
check "tunnel removed" bash -c "! docker exec $VM ip link show wg-labtunnel"
check "direct internet again" vm 'curl -sf -m 10 https://1.1.1.1/cdn-cgi/trace'

echo; echo "$IMAGE: $passed passed, $failed failed"
[[ $failed -eq 0 ]]
