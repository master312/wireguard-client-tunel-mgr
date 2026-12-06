# shellcheck shell=bash disable=SC2034,SC2015
# Shared by install.sh and upgrade.sh (sourced, not run on its own).

APP=/opt/lab-tunnel-manager
ETC=/etc/lab-tunnel-manager
UNITS=/etc/systemd/system
SERVICE=lab-tunnel-manager.service
KILLSWITCH=lab-tunnel-manager-killswitch.service
TABLE=lab_tunnel_manager
STAGE=$APP.new          # the new version, copied and checked before it replaces $APP
ROLLBACK=$APP.rollback  # the previous version and its units, kept until an upgrade has succeeded

step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33mWarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

is_installed() { [[ -f $UNITS/$SERVICE ]]; }
version_of() { python3 -I "$1/lab_tunnel_manager.py" version 2>/dev/null | awk '{print $NF}'; }
port_of() { python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['port'])" "$ETC/settings.json" 2>/dev/null || true; }
ufw_on() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; }

# Only one install or upgrade at a time. A half-copied new version never outlives the script.
take_lock() {
    exec 9>/run/lab-tunnel-manager-setup.lock
    flock -n 9 || die "Another install or upgrade is running."
    trap 'rm -rf "$STAGE"' EXIT
}

check_source() {
    local f
    for f in lab_tunnel_manager.py uninstall.sh web/index.html web/app.js web/style.css; do
        [[ -f $SRC/$f ]] || die "$f is missing. Run this from the unpacked release folder."
    done
    [[ $SRC != "$APP" && $SRC != "$APP".* ]] || die "Run the script from the unpacked release folder, not from $SRC."
}

check_system() {
    if [[ -r /etc/os-release ]]; then . /etc/os-release; fi
    [[ ${ID:-} == ubuntu ]] || echo "Note: made for Ubuntu, this is ${PRETTY_NAME:-an unknown system}. Continuing anyway."
    command -v systemctl >/dev/null || die "systemd is required."
    command -v flock >/dev/null || die "flock is required (package util-linux)."
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null || die "Python 3.10 or newer is required (python3)."
    systemctl is-active --quiet systemd-resolved \
        || die "systemd-resolved is not running. Lab Tunnel Manager uses it to send DNS through the VPN (it's on by default on Ubuntu)."
}

# After WireGuard tools are installed: the kernel must support WireGuard, and wg-quick needs
# `resolvconf`, which systemd-resolved provides as resolvectl when called by that name.
check_wireguard() {
    command -v wg-quick >/dev/null && command -v nft >/dev/null || die "wireguard-tools and nftables are not installed."
    if ! ip link show wg-ltm-probe >/dev/null 2>&1; then
        ip link add wg-ltm-probe type wireguard 2>/dev/null || die "This kernel has no WireGuard support (Ubuntu's kernels have it built in)."
        ip link delete wg-ltm-probe
    fi
    if ! command -v resolvconf >/dev/null; then
        ln -s "$(command -v resolvectl)" /usr/local/sbin/resolvconf
        echo "Linked resolvconf -> resolvectl (wg-quick needs it for DNS)"
    fi
}

apt_install() {  # no recommends: the kernel already has WireGuard, and recommends can pull in udev and DKMS
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -qq \
        && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold \
            install -y -qq --no-install-recommends "$@" >/dev/null
}

# Copy the release to $STAGE and check that it runs. Nothing installed is touched.
stage_files() {
    rm -rf "$STAGE"
    install -d -m 755 "$STAGE" "$STAGE/web" \
        && install -m 755 "$SRC/lab_tunnel_manager.py" "$SRC/uninstall.sh" "$STAGE/" \
        && install -m 644 "$SRC/web/index.html" "$SRC/web/app.js" "$SRC/web/style.css" "$STAGE/web/" \
        || die "Could not copy the files to $STAGE (is the disk full?)."
    if [[ -f $SRC/README.md ]]; then install -m 644 "$SRC/README.md" "$STAGE/"; fi
    [[ -n $(version_of "$STAGE") ]] || die "The new lab_tunnel_manager.py does not run with this Python."
}

write_units() {
    local nft
    nft=$(command -v nft)
    # Every step is checked: this also runs where bash's `set -e` doesn't apply (inside `|| rollback`).
    cat > "$UNITS/$KILLSWITCH" <<EOF || return 1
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
ExecStart=$nft -f $ETC/killswitch.nft
ExecReload=$nft -f $ETC/killswitch.nft
# No ExecStop: stopping this unit leaves the rules in place. Only uninstall.sh removes them.

[Install]
WantedBy=sysinit.target
EOF
    cat > "$UNITS/$SERVICE" <<EOF || return 1
[Unit]
Description=Lab Tunnel Manager (WireGuard switcher and leak monitor)
Documentation=file://$APP/README.md
Wants=$KILLSWITCH
# After the tunnel's own unit, so at boot the service finds the tunnel up instead of racing it.
After=network.target systemd-resolved.service $KILLSWITCH wg-quick@wg-labtunnel.service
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
    systemctl daemon-reload || return 1
}

# Wait until the service answers on its port as version $2.
wait_healthy() {
    python3 - "$1" "$2" <<'EOF'
import json, sys, time, urllib.request
port, want = sys.argv[1], sys.argv[2]
for _ in range(45):
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=2) as r:
            if json.load(r).get('version') == want:
                sys.exit(0)
    except Exception:
        pass
    time.sleep(1)
sys.exit(1)
EOF
}

# Our firewall table is loaded: the kill switch, or (turned off on the page) just the page's protection.
rules_loaded() { nft list chain inet "$TABLE" input >/dev/null 2>&1; }

print_addresses() {
    local ip
    echo "Open the page:"
    for ip in $(ip -4 -o addr show scope global | awk '$2 != "wg-labtunnel" && $2 !~ /^(docker|br-|veth)/ {split($4, a, "/"); print a[1]}'); do
        echo "    http://$ip:$1"
    done
}
