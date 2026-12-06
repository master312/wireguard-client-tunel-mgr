# Lab Tunnel Manager

A small web page for one Ubuntu VM that:

- **switches between WireGuard VPNs** (private, business, paid…) with one click,
- **blocks the internet whenever no VPN is working** (kill switch), so nothing ever leaves outside the VPN,
- **checks for leaks** every few seconds (public IP, DNS, IPv6, tunnel, kill switch), with a *Check now* button,
- **shows the VM's network interfaces** and their addresses.

It's one Python file using only the standard library, plus the web page. No pip, no database, no Docker.

## Install

Requirements: Ubuntu 22.04 or newer, with Python 3.10+, systemd and systemd-resolved (all there by default).

Copy the release to the VM and run its installer:

```bash
scp lab-tunnel-manager-1.0.0.zip my-vm:
ssh my-vm
unzip lab-tunnel-manager-1.0.0.zip    # or, without unzip: python3 -m zipfile -e lab-tunnel-manager-1.0.0.zip .
sudo bash lab-tunnel-manager-1.0.0/install.sh
```

It asks three things (Enter keeps the value in brackets):

1. **Port** for the web page (default 8080).
2. **Allowed ranges**: which addresses may open the page. Give one or more, separated by spaces or commas,
   for example `192.168.50.0/24 10.0.0.5`. `0.0.0.0/0` means any IPv4 address, `::/0` any IPv6 address, and
   `all` both. The suggestion includes the computer you're connected from over SSH.
3. **Password** for the page (at least 8 characters).

Then it installs `wireguard-tools` and `nftables` if they're missing, turns the kill switch on, starts the
service and prints the address to open. If ufw is on, it opens the page's port in ufw too.

**From that moment the VM only reaches the internet through a VPN.** Your local network (SSH, the page)
keeps working.

**Update:** unpack the new release and run its `install.sh`. Your VPNs, settings and password are kept.

**Uninstall:** `sudo /opt/lab-tunnel-manager/uninstall.sh` removes everything, including the kill switch. Add
`--purge` to also delete the VPN configs and settings.

## Use

1. Open the page and log in.
2. **Add VPN**: give it a name and paste the WireGuard config from your provider or server, or choose or
   drop the `.conf` file. It's checked before it's saved, and the page says what's wrong if it can't be used.
3. **Connect**. Lab Tunnel Manager only calls it connected once traffic actually flows through the new VPN.

**Details** on a VPN shows its settings (never the private key), live traffic, and this VM's public key,
which is what you register on your own WireGuard server. From there:

| Button | What it does |
|---|---|
| **Edit** | Rename the VPN, or paste a new config for it. |
| **Disconnect** | Stops the VPN. The kill switch stays on, so the VM has no internet until you connect one again. |
| **Remove** | Deletes the config. Removing the VPN in use disconnects it first. |

**When a switch fails**, what happens depends on whether the current VPN was working:

| Before the switch | Result |
|---|---|
| The current VPN was working | Lab Tunnel Manager goes back to it. Nothing is lost. |
| The current VPN was already down | Lab Tunnel Manager stays on the new one and keeps retrying it. |

**Editing the VPN in use** follows the same rule. If the old config was working and the new one doesn't
connect, the old config is kept.

### What the config must have

- One `[Interface]` with `PrivateKey` and `Address`.
- One `[Peer]` with `PublicKey`, `Endpoint` and `AllowedIPs`. `AllowedIPs` must cover everything
  (`0.0.0.0/0`), because all traffic goes through the VPN.

Lab Tunnel Manager changes a few things and tells you when it does:

| In the config | What happens |
|---|---|
| No `DNS` line | Cloudflare `1.1.1.1` is added. Lookups still go through the VPN. |
| No `::/0` in `AllowedIPs` | Accepted. IPv6 traffic is then blocked, and IPv4 works normally. |
| `0.0.0.0/1, 128.0.0.0/1` and similar | Written as `0.0.0.0/0`, which means the same. |
| `PostUp`, `PreDown`, … scripts | Removed: they would run as root, and the kill switch is built in. |
| `Table`, `FwMark`, `SaveConfig` | Removed: Lab Tunnel Manager sets these itself. |
| `IncludedApplications`, `ExcludedApplications` | Removed: they only apply in the Android app. |
| `Endpoint` is a name (`vpn.example.com`) | Looked up each time you connect, so the server's address can change. |
| IPv6 is turned off on the VM | The config's IPv6 parts are left out when connecting. |

### The status at the top

| Status | Meaning |
|---|---|
| **Protected** (green) | All checks pass. |
| **Leak detected** (red) | Traffic got out without the VPN, or the kill switch is off. The failing check says what. |
| **VPN not working** (amber) | The VPN isn't working, but the kill switch blocks everything, so nothing leaks. Lab Tunnel Manager keeps reconnecting by itself. |
| **No VPN** (amber) | No VPN is connected, so the internet is blocked. |

The browser tab title and icon follow the status, so a leak is visible even in a background tab.

### Leak checks

| Check | How |
|---|---|
| Kill switch | The firewall rules are loaded (`nft list chain inet lab_tunnel_manager output`). |
| Tunnel | The VPN server answered recently (`wg show`), and internet traffic is routed into the tunnel. |
| Public IP | `https://1.1.1.1/cdn-cgi/trace` answers through the tunnel, and not from your home IP (noted at install). |
| DNS | A lookup of `whoami.akamai.net` through the system resolver was answered via the tunnel. |
| IPv6 | `https://[2606:4700:4700::1111]/cdn-cgi/trace` is unreachable, or goes through the tunnel. |

The checks run in the service all the time, whether or not the page is open. Leaks and lost connections are
logged as events.

## Commands

```bash
journalctl -u lab-tunnel-manager -f          # follow the log (add -p warning for problems only)
systemctl status lab-tunnel-manager          # is it running?
sudo lab-tunnel-manager check                # run the leak checks in the terminal
sudo lab-tunnel-manager setup                # change port, allowed ranges or password (applied right away)
sudo lab-tunnel-manager password             # change only the password (logs out every browser)
lab-tunnel-manager version
sudo /opt/lab-tunnel-manager/uninstall.sh    # remove everything; --purge also deletes VPN configs
```

## How it works

```
 lab-tunnel-manager-killswitch.service ── loads /etc/lab-tunnel-manager/killswitch.nft at boot, before the network
 wg-quick@wg-labtunnel.service ─── runs the active VPN (/etc/wireguard/wg-labtunnel.conf)
 lab-tunnel-manager.service ────────────── the web page + API, leak checks, self-repair
```

**Kill switch.** An nftables table lets out only:
- the tunnel;
- WireGuard's own encrypted packets;
- the local network, except its DNS servers, so lookups can't slip out;
- DHCP;
- answers to connections made to the VM.

Everything else is rejected. Docker containers' traffic gets the same rules.

Nothing on the VPN side can open a connection to the VM or its containers. This protects SSH and any
published ports from the VPN provider's network. The page's port only accepts the allowed ranges.

**One tunnel interface.** Whichever VPN is active runs as `wg-labtunnel`, so the firewall rules never change
when you switch. The active config pins the server's IP, so the tunnel can come up at boot without DNS. That
matters, because the kill switch blocks DNS until the tunnel is up.

**Independent pieces.** The kill switch and the tunnel are separate systemd units. They keep working if the
service crashes or is stopped, and they come back at boot even if the service doesn't start.

**Self-repair:**
- The kill switch is reloaded within 2 seconds if it goes missing. If its file is damaged, the rules are
  rebuilt from the settings. It is also reloaded after `nftables.service` restarts or reloads, since that
  service flushes all rules.
- A tunnel that's down, or whose server stopped answering, is reconnected.
- After a reboot, the tunnel is restored.
- systemd restarts the service if it exits, and its watchdog restarts it if it hangs.

**Switching** stops the tunnel, writes the new config and starts it again. It then waits up to 20 seconds
for traffic to flow through the new VPN. If it doesn't, the rules in [Use](#use) decide whether to go back.

**Login.** There is one password, stored as a scrypt hash. A login lasts 30 days (a signed cookie). Each wrong
password costs a second.

### Files

| Path | What |
|---|---|
| `/opt/lab-tunnel-manager/` | The program (`lab_tunnel_manager.py`, `web/`, `uninstall.sh`), replaced on update |
| `/etc/lab-tunnel-manager/settings.json` | Port, allowed ranges, password hash, home IP |
| `/etc/lab-tunnel-manager/vpns/<id>.conf` | Your VPN configs (root only) |
| `/etc/lab-tunnel-manager/killswitch.nft` | The kill switch rules (written by setup) |
| `/etc/wireguard/wg-labtunnel.conf` | The active VPN, as run by wg-quick (written on connect) |
| `/var/lib/lab-tunnel-manager/` | Active VPN, check interval, event history |
| `/usr/local/sbin/lab-tunnel-manager` | Shortcut to `lab_tunnel_manager.py` |

## Troubleshooting

- **The page doesn't open.** Check `systemctl status lab-tunnel-manager`, then
  `journalctl -u lab-tunnel-manager -n 50`. Is your computer's address in the allowed ranges? Change them with
  `sudo lab-tunnel-manager setup`.
- **Connect fails.** The error says why. `journalctl -u wg-quick@wg-labtunnel -n 30` has wg-quick's own output.
- **"The VPN server did not answer."** Either the keys don't match the server, or UDP to the server's port is
  blocked on your network.
- **"The VPN server answered, but no internet traffic gets through it."** The keys are right, but the server
  doesn't pass traffic on. Check the `Address` in the config (it must be the one the server expects for this
  key), and the server's IP forwarding and NAT.
- **Need the internet without a VPN**, for example to repair something: stop the service first
  (`sudo systemctl stop lab-tunnel-manager`), then `sudo nft delete table inet lab_tunnel_manager`.
  `sudo systemctl start lab-tunnel-manager` puts the kill switch back. With the service running, it would put
  it back within 2 seconds.
- **Other VPNs or overlays** (Tailscale, ZeroTier, another WireGuard) can't reach the internet on this VM:
  the kill switch only lets traffic out through `wg-labtunnel`.
- **Port forwarding from the VPN provider** doesn't reach this VM, because connections from the VPN side are
  blocked.

## Security notes

- The page is plain HTTP, so the password crosses your LAN unencrypted. Keep the allowed ranges tight.
- **Log out** ends the login in that browser only. `sudo lab-tunnel-manager password` logs out every browser.
- **Home IP:** your home IP is recorded at install so the leak check can recognise it. If your ISP changes it,
  run `sudo lab-tunnel-manager setup` and press Enter through the questions to record the new one.

## Development

```bash
python3 -m unittest discover -s tests -v     # unit tests: parsing, ranges, rules, sessions, switching rules
tests/killswitch_test.sh                     # kill switch + real WireGuard tunnel in throwaway namespaces (no root)
tests/ubuntu_test.sh ubuntu:24.04            # full install on real Ubuntu in Docker, then breaks things on purpose
./package.sh                                 # checks, then builds dist/lab-tunnel-manager-<version>.zip + .sha256
```

`tests/ubuntu_test.sh` runs privileged containers. Read the warning at its top before running it.

The version is `VERSION` in `lab_tunnel_manager.py`. The page talks to the service through a small JSON API,
listed at the top of `web/app.js`. A later desktop app for COSMIC can use the same API: see [TODO.md](TODO.md).
