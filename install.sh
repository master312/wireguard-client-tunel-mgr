#!/usr/bin/env bash
# Install or update Lab Tunnel Manager on this Ubuntu VM.
# Run it again at any time to update: VPNs and settings are kept, and Enter keeps each answer.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP=/opt/lab-tunnel-manager
ETC=/etc/lab-tunnel-manager
UNITS=/etc/systemd/system

step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die()  { printf '\n\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }
port_of() { python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['port'])" "$ETC/settings.json" 2>/dev/null || true; }
ufw_on() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; }

if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null || die "Run this as root."
    exec sudo -- bash "$0" "$@"
fi
[[ -f $SRC/lab_tunnel_manager.py && -f $SRC/web/index.html ]] || die "Run this from the lab-tunnel-manager folder (next to lab_tunnel_manager.py and web/)."
[[ $SRC != "$APP" ]] || die "Run the install.sh of the new version (the unpacked folder), not the copy in $APP."

step "1/6 Checking the system"
if [[ -r /etc/os-release ]]; then . /etc/os-release; fi
[[ ${ID:-} == ubuntu ]] || echo "Note: made for Ubuntu, this is ${PRETTY_NAME:-an unknown system}. Continuing anyway."
command -v systemctl >/dev/null || die "systemd is required."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null || die "Python 3.10 or newer is required (python3)."
systemctl is-active --quiet systemd-resolved \
    || die "systemd-resolved is not running. Lab Tunnel Manager uses it to send DNS through the VPN (it's on by default on Ubuntu)."

missing=()
command -v wg-quick >/dev/null || missing+=(wireguard-tools)
command -v nft >/dev/null || missing+=(nftables)
if ((${#missing[@]})); then
    echo "Installing ${missing[*]}..."
    # No recommends: the kernel already has WireGuard, and recommends can pull in udev and DKMS.
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}" >/dev/null \
        || die "Could not install ${missing[*]}. If the kill switch is already on, connect a VPN first."
fi
if ! ip link show wg-ltm-probe >/dev/null 2>&1; then
    ip link add wg-ltm-probe type wireguard 2>/dev/null || die "This kernel has no WireGuard support (Ubuntu's kernels have it built in)."
    ip link delete wg-ltm-probe
fi
# wg-quick sets the VPN's DNS with the `resolvconf` command. On Ubuntu, systemd-resolved
# provides it as resolvectl, which acts as resolvconf when called by that name.
if ! command -v resolvconf >/dev/null; then
    ln -s "$(command -v resolvectl)" /usr/local/sbin/resolvconf
    echo "Linked resolvconf -> resolvectl (wg-quick needs it for DNS)"
fi
echo "OK: $(python3 --version), $(wg --version | cut -d' ' -f1-2), $(nft --version | cut -d' ' -f1-2)"

step "2/6 Copying files to $APP"
install -d -m 755 "$APP" "$APP/web"
install -m 755 "$SRC/lab_tunnel_manager.py" "$SRC/uninstall.sh" "$APP/"
install -m 644 "$SRC/web/index.html" "$SRC/web/app.js" "$SRC/web/style.css" "$APP/web/"
install -m 644 "$SRC/README.md" "$APP/README.md" 2>/dev/null || true
ln -sf "$APP/lab_tunnel_manager.py" /usr/local/sbin/lab-tunnel-manager
python3 -I "$APP/lab_tunnel_manager.py" version || die "lab_tunnel_manager.py does not run with this Python."

step "3/6 Settings"
old_port=$(port_of)
python3 -I "$APP/lab_tunnel_manager.py" setup --no-apply
port=$(port_of)

step "4/6 Kill switch"
NFT=$(command -v nft)
cat > "$UNITS/lab-tunnel-manager-killswitch.service" <<EOF
[Unit]
Description=Lab Tunnel Manager kill switch (no internet except through the VPN)
Documentation=file://$APP/README.md
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target nftables.service
Conflicts=shutdown.target
# nftables.service flushes every rule when it starts, stops or reloads: load ours again after it.
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NFT -f $ETC/killswitch.nft
ExecReload=$NFT -f $ETC/killswitch.nft
# No ExecStop: stopping this unit leaves the rules in place. Only uninstall.sh removes them.

[Install]
WantedBy=sysinit.target
EOF
systemctl daemon-reload
systemctl enable --quiet lab-tunnel-manager-killswitch.service
systemctl restart lab-tunnel-manager-killswitch.service \
    || die "The kill switch rules did not load. See: journalctl -u lab-tunnel-manager-killswitch"
echo "On. From now on this VM reaches the internet only through a VPN."
echo "Your local network (SSH, the web page) keeps working."

step "5/6 Service"
cat > "$UNITS/lab-tunnel-manager.service" <<EOF
[Unit]
Description=Lab Tunnel Manager (WireGuard switcher and leak monitor)
Documentation=file://$APP/README.md
Wants=lab-tunnel-manager-killswitch.service
# After the tunnel's own unit, so at boot the service finds the tunnel up instead of racing it.
After=network.target systemd-resolved.service lab-tunnel-manager-killswitch.service wg-quick@wg-labtunnel.service
# Never give up restarting.
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/bin/python3 -I $APP/lab_tunnel_manager.py serve
Restart=always
RestartSec=3
# The service checks in every few seconds; if it hangs, systemd restarts it.
WatchdogSec=180
TimeoutStartSec=30
TimeoutStopSec=15
UMask=0077
StateDirectory=lab-tunnel-manager
StateDirectoryMode=0700
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --quiet lab-tunnel-manager.service
systemctl restart lab-tunnel-manager.service

if ufw_on; then
    # ufw would drop the page's port; Lab Tunnel Manager's own rules still limit it to the allowed ranges.
    [[ -n $old_port && $old_port != "$port" ]] && ufw delete allow "$old_port/tcp" >/dev/null 2>&1 || true
    ufw allow "$port/tcp" comment 'Lab Tunnel Manager web page' >/dev/null && echo "ufw is on: opened port $port for the page."
fi

step "6/6 Checking that it answers"
ok=
for _ in $(seq 1 30); do
    if python3 -c "import urllib.request, sys; urllib.request.urlopen('http://127.0.0.1:$port/healthz', timeout=2)" 2>/dev/null; then
        ok=1; break
    fi
    sleep 1
done
[[ $ok ]] || die "The service did not answer on port $port. See: journalctl -u lab-tunnel-manager -n 50"
nft list table inet lab_tunnel_manager >/dev/null || die "The kill switch is not loaded. See: journalctl -u lab-tunnel-manager-killswitch"
echo "Running: $(python3 -I "$APP/lab_tunnel_manager.py" version)"

lan=$(ip -4 -o addr show scope global | awk '$2 != "wg-labtunnel" && $2 !~ /^(docker|br-|veth)/ {split($4, a, "/"); print a[1]}')
echo
echo "Open the page:"
for ip in $lan; do echo "    http://$ip:$port"; done
cat <<EOF

Useful commands:
    journalctl -u lab-tunnel-manager -f          follow the log
    systemctl status lab-tunnel-manager          is it running?
    sudo lab-tunnel-manager check                run the leak checks in this terminal
    sudo lab-tunnel-manager setup                change port, allowed ranges or password
    sudo $APP/uninstall.sh    remove Lab Tunnel Manager (the kill switch too)
To update, unpack the new version and run its install.sh.
EOF
