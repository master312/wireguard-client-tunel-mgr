# Lab Tunnel Manager

A small web page for switching WireGuard VPNs on an Ubuntu VM, with a kill switch so the VM never
reaches the internet without a VPN.

## Features

- Switch between WireGuard VPNs with one click. Add them by pasting or dropping a `.conf` file.
- Kill switch: if the VPN drops, the internet is blocked instead of leaking. The local network keeps working.
  It can be turned off on the page, which then shows a red warning until it's back on.
- Leak checks every few seconds (public IP, DNS, IPv6), plus a "Check now" button, and a 30-hour history.
- Reconnects a dead VPN by itself, and goes back to the previous VPN if a new one doesn't work.
- Shows the VM's network interfaces and public IP.
- Password-protected, and only reachable from the address ranges you allow.
- One Python file, no dependencies beyond what Ubuntu already has.

## Install

On Ubuntu 22.04 or newer:

```bash
unzip lab-tunnel-manager-<version>.zip
sudo bash lab-tunnel-manager-<version>/install.sh
```

It asks for a port, which addresses may open the page, and a password, then prints the page's address.
To upgrade, unpack the new release and run `sudo bash lab-tunnel-manager-<version>/upgrade.sh`. It keeps your
settings and VPNs, and puts the previous version back if anything fails. To remove it:
`sudo /opt/lab-tunnel-manager/uninstall.sh`.

Note: right after installing, the VM only reaches the internet once you connect a VPN.

## Development

```bash
python3 -m unittest discover -s tests   # unit tests
tests/killswitch_test.sh                # kill switch with a real tunnel, no root needed
./package.sh                            # build dist/lab-tunnel-manager-<version>.zip
```
