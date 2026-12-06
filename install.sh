#!/usr/bin/env bash
# Install Lab Tunnel Manager on this Ubuntu VM. Already installed? Use upgrade.sh instead.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -f $SRC/common.sh ]] || { echo "common.sh is missing. Run this from the unpacked release folder." >&2; exit 1; }
. "$SRC/common.sh"

if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null || die "Run this as root."
    exec sudo -- bash "$0" "$@"
fi
check_source
take_lock

if is_installed; then
    cat <<EOF
Lab Tunnel Manager is already installed (version $(version_of "$APP" || true)).

  To update it to this release:      sudo bash $SRC/upgrade.sh
  To change port, ranges, password:  sudo lab-tunnel-manager setup
  To start over:                     sudo $APP/uninstall.sh, then run this again
EOF
    exit 1
fi

step "1/6 Checking the system"
check_system
missing=()
command -v wg-quick >/dev/null || missing+=(wireguard-tools)
command -v nft >/dev/null || missing+=(nftables)
if ((${#missing[@]})); then
    echo "Installing ${missing[*]}..."
    apt_install "${missing[@]}" || die "Could not install ${missing[*]}."
fi
check_wireguard
echo "OK: $(python3 --version), $(wg --version | cut -d' ' -f1-2), $(nft --version | cut -d' ' -f1-2)"

step "2/6 Copying files to $APP"
stage_files
rm -rf "$APP" "$ROLLBACK"  # left over from an earlier, unfinished install
mv "$STAGE" "$APP"
ln -sf "$APP/lab_tunnel_manager.py" /usr/local/sbin/lab-tunnel-manager
echo "Version $(version_of "$APP")"

step "3/6 Settings"
old_port=$(port_of)
python3 -I "$APP/lab_tunnel_manager.py" setup --no-apply
port=$(port_of)

step "4/6 Kill switch"
write_units || die "Could not write the systemd units to $UNITS."
systemctl enable --quiet "$KILLSWITCH"
systemctl restart "$KILLSWITCH" || die "The kill switch rules did not load. See: journalctl -u $KILLSWITCH"
echo "On. From now on this VM reaches the internet only through a VPN."
echo "Your local network (SSH, the web page) keeps working."

step "5/6 Service"
systemctl enable --quiet "$SERVICE"
systemctl restart "$SERVICE"
if ufw_on; then
    # ufw would drop the page's port; Lab Tunnel Manager's own rules still limit it to the allowed ranges.
    if [[ -n $old_port && $old_port != "$port" ]]; then ufw delete allow "$old_port/tcp" >/dev/null 2>&1 || true; fi
    ufw allow "$port/tcp" comment 'Lab Tunnel Manager web page' >/dev/null && echo "ufw is on: opened port $port for the page."
fi

step "6/6 Checking that it answers"
wait_healthy "$port" "$(version_of "$APP")" || die "The service did not answer on port $port. See: journalctl -u lab-tunnel-manager -n 50"
killswitch_loaded || die "The kill switch is not loaded. See: journalctl -u $KILLSWITCH"
echo "Running."

echo
print_addresses "$port"
cat <<EOF

Useful commands:
    journalctl -u lab-tunnel-manager -f          follow the log
    systemctl status lab-tunnel-manager          is it running?
    sudo lab-tunnel-manager check                run the leak checks in this terminal
    sudo lab-tunnel-manager setup                change port, allowed ranges or password
    sudo $APP/uninstall.sh    remove Lab Tunnel Manager (the kill switch too)
To update later, unpack the new release and run its upgrade.sh.
EOF
