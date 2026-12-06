#!/usr/bin/env bash
# Remove Lab Tunnel Manager: the service, the VPN tunnel and the kill switch.
# VPN configs and settings in /etc/lab-tunnel-manager are kept unless you pass --purge.
#   sudo /opt/lab-tunnel-manager/uninstall.sh [--purge] [--yes]
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    exec sudo -- bash "$0" "$@"
fi
purge=0 yes=0
for arg in "$@"; do
    case $arg in
        --purge) purge=1 ;;
        --yes|-y) yes=1 ;;
        *) echo "Usage: $0 [--purge] [--yes]"; exit 2 ;;
    esac
done

echo "This disconnects the VPN and turns the kill switch off:"
echo "afterwards this VM's traffic goes out directly, without a VPN."
if ((!yes)); then
    read -rp "Remove Lab Tunnel Manager? [y/N] " answer
    [[ $answer == [yY]* ]] || { echo "Nothing changed."; exit 1; }
fi

port=$(python3 -c "import json; print(json.load(open('/etc/lab-tunnel-manager/settings.json'))['port'])" 2>/dev/null || true)
systemctl disable --now lab-tunnel-manager.service 2>/dev/null || true
systemctl disable --now wg-quick@wg-labtunnel.service 2>/dev/null || true
systemctl disable lab-tunnel-manager-killswitch.service 2>/dev/null || true
nft delete table inet lab_tunnel_manager 2>/dev/null || true
rm -f /etc/systemd/system/lab-tunnel-manager.service /etc/systemd/system/lab-tunnel-manager-killswitch.service
rm -f /usr/local/sbin/lab-tunnel-manager /etc/wireguard/wg-labtunnel.conf
# install.sh linked resolvconf to resolvectl for wg-quick; remove the link if it's still that one
if [[ -L /usr/local/sbin/resolvconf && $(readlink /usr/local/sbin/resolvconf) == */resolvectl ]]; then
    rm -f /usr/local/sbin/resolvconf
fi
if [[ -n $port ]] && command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw delete allow "$port/tcp" >/dev/null 2>&1 || true
fi
systemctl daemon-reload
systemctl reset-failed lab-tunnel-manager.service lab-tunnel-manager-killswitch.service wg-quick@wg-labtunnel.service 2>/dev/null || true
rm -rf /opt/lab-tunnel-manager /opt/lab-tunnel-manager.new /opt/lab-tunnel-manager.rollback

if ((purge)); then
    rm -rf /etc/lab-tunnel-manager /var/lib/lab-tunnel-manager
    echo "Removed Lab Tunnel Manager, its settings, VPN configs and history."
else
    echo "Removed Lab Tunnel Manager. VPN configs and settings are still in /etc/lab-tunnel-manager (use --purge to delete them)."
fi
