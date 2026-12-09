#!/usr/bin/env bash
# Upgrade an installed Lab Tunnel Manager to this release. Asks nothing: settings, VPNs and the
# running tunnel are kept. Also updates wireguard-tools and nftables when apt can reach the internet.
# If anything fails, the previous version is put back.
#   sudo bash upgrade.sh [--force]      --force also allows going back to an older version
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -f $SRC/common.sh ]] || { echo "common.sh is missing. Run this from the unpacked release folder." >&2; exit 1; }
. "$SRC/common.sh"

force=0
for arg in "$@"; do
    case $arg in
        --force) force=1 ;;
        *) echo "Usage: sudo bash $0 [--force]"; exit 2 ;;
    esac
done
if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null || die "Run this as root."
    exec sudo -- bash "$0" "$@"
fi
check_source
take_lock

# An earlier upgrade that was cut off (power loss, kill -9) may have left the program moved aside.
if [[ ! -d $APP && -d $ROLLBACK/app ]]; then
    mv "$ROLLBACK/app" "$APP"
    echo "Restored $APP from an upgrade that did not finish."
fi
rm -rf "$STAGE" "$ROLLBACK"

is_installed || die "Lab Tunnel Manager is not installed yet. Run: sudo bash $SRC/install.sh"
[[ -f $ETC/settings.json ]] || die "$ETC/settings.json is missing. Run: sudo lab-tunnel-manager setup"
old=$(version_of "$APP" || true)
new=$(version_of "$SRC" || true)
[[ -n $new ]] || die "This release's lab_tunnel_manager.py does not run with this Python."
if [[ -n $old && $old != "$new" && $(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -1) == "$old" ]] && ((!force)); then
    die "Version $old is installed, which is newer than this release ($new). Use --force to go back to $new anyway."
fi
echo "Upgrading Lab Tunnel Manager ${old:-(unknown version)} -> $new"
[[ $old == "$new" ]] && echo "Same version: its files and units are installed again (a repair)."

step "1/5 Checking the system"
check_system

step "2/5 Updating WireGuard and nftables"
# Needs the internet, which the kill switch only allows through a connected VPN.
if apt_install wireguard-tools nftables; then
    echo "Up to date: $(wg --version | cut -d' ' -f1-2), $(nft --version | cut -d' ' -f1-2)"
else
    warn "Could not update them with apt (no VPN connected?). Keeping the installed ones."
fi
check_wireguard

step "3/5 Checking the new version"
stage_files
python3 -I "$STAGE/lab_tunnel_manager.py" rules --help >/dev/null 2>&1 \
    || die "This release is older than upgrade.sh itself and can't be installed with it. Nothing was changed."
python3 -I "$STAGE/lab_tunnel_manager.py" rules --check \
    || die "The new version's kill switch rules don't work with the current settings. Nothing was changed."
port=$(port_of)
[[ -n $port ]] || die "Could not read the port from $ETC/settings.json. Nothing was changed."
# The service runs after the upgrade if it's enabled, as install.sh sets it up.
run_after=0
systemctl is-enabled --quiet "$SERVICE" && run_after=1

step "4/5 Installing it"
# Keep everything needed to go back: the program, both units and the kill switch rules.
install -d -m 700 "$ROLLBACK"
cp -p "$UNITS/$SERVICE" "$UNITS/$KILLSWITCH" "$ROLLBACK/" \
    || die "Could not back up the current version. Nothing was changed."
# Missing only if someone deleted it; the new version writes it again.
if [[ -f $ETC/killswitch.nft ]]; then cp -p "$ETC/killswitch.nft" "$ROLLBACK/" || die "Could not back up the current version. Nothing was changed."; fi

rollback() {
    trap - INT TERM HUP
    set +e
    printf '\n\033[31mThe upgrade failed: %s\033[0m\nPutting %s back...\n' "$1" "${old:-the previous version}" >&2
    if [[ -d $ROLLBACK/app ]]; then
        rm -rf "$APP"
        mv "$ROLLBACK/app" "$APP"
    fi
    cp -p "$ROLLBACK/$SERVICE" "$ROLLBACK/$KILLSWITCH" "$UNITS/"
    if [[ -f $ROLLBACK/killswitch.nft ]]; then cp -p "$ROLLBACK/killswitch.nft" "$ETC/"; fi
    systemctl daemon-reload
    nft -f "$ETC/killswitch.nft" || systemctl restart "$KILLSWITCH"
    # The service puts back the choice made on the page (kill switch on or off) within seconds.
    if ((run_after)); then systemctl restart "$SERVICE"; fi
    if rules_loaded; then echo "Firewall rules: loaded." >&2; else echo "Firewall rules: NOT loaded, check: sudo nft list ruleset" >&2; fi
    rm -rf "$STAGE" "$ROLLBACK"
    die "Back on ${old:-the previous version}. Details: journalctl -u lab-tunnel-manager -n 50"
}

upgrade() {
    if [[ -d $APP ]]; then mv "$APP" "$ROLLBACK/app" || return 1; fi  # missing if someone deleted it: a repair
    mv "$STAGE" "$APP" || return 1
    ln -sf "$APP/lab_tunnel_manager.py" /usr/local/sbin/lab-tunnel-manager || return 1
    write_units || return 1
    systemctl enable --quiet "$KILLSWITCH" || return 1
    # Replaces the rules in one step: the kill switch is never off, and the tunnel stays up.
    python3 -I "$APP/lab_tunnel_manager.py" rules || return 1
    if ((run_after)); then
        systemctl restart "$SERVICE" || return 1
    fi
}

trap 'rollback "interrupted"' INT TERM HUP
upgrade || rollback "a step did not work (see above)"

step "5/5 Checking that it works"
rules_loaded || rollback "the firewall rules are not loaded"
if ((run_after)); then
    wait_healthy "$port" "$new" || rollback "the new version did not answer on port $port"
    echo "Running version $new."
else
    echo "The service is disabled, so it was left stopped. Start it with: sudo systemctl enable --now $SERVICE"
fi
trap - INT TERM HUP
rm -rf "$ROLLBACK"

echo
echo "Upgraded to $new. Settings, VPNs and the VPN connection were kept."
print_addresses "$port"
