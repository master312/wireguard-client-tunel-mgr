#!/usr/bin/env python3
"""Lab Tunnel Manager: WireGuard VPN switcher, kill switch and leak monitor for one Ubuntu VM.

Python standard library only. Runs as root under systemd; install.sh sets it all up.

Installed as the `lab-tunnel-manager` command:

    lab-tunnel-manager serve      run the web service (systemd starts this)
    lab-tunnel-manager setup      ask for port, allowed ranges and password; apply them
    lab-tunnel-manager password   change the web page password
    lab-tunnel-manager check      run the leak checks once and print them
    lab-tunnel-manager version    print the version

How it fits together:
  * Each VPN is a WireGuard config in /etc/lab-tunnel-manager/vpns/<id>.conf.
  * The active one is written to /etc/wireguard/wg-labtunnel.conf and run by the stock
    wg-quick@wg-labtunnel unit, so the tunnel comes back at boot even if this service doesn't.
  * The kill switch is an nftables table loaded at boot by lab-tunnel-manager-killswitch.service:
    nothing leaves for the internet except through the tunnel. This service reloads it if
    it ever goes missing.
  * A background loop runs the leak checks, reconnects a dead tunnel and feeds the systemd
    watchdog, so systemd restarts the service if it ever hangs.
"""
from __future__ import annotations

import argparse
import base64
import collections
import errno
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import dataclasses
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

VERSION = '1.0.4'

# Paths can be moved with environment variables (used by the tests).
ETC_DIR = Path(os.environ.get('LAB_TUNNEL_MANAGER_ETC', '/etc/lab-tunnel-manager'))
STATE_DIR = Path(os.environ.get('LAB_TUNNEL_MANAGER_STATE', '/var/lib/lab-tunnel-manager'))
WG_DIR = Path(os.environ.get('LAB_TUNNEL_MANAGER_WG_DIR', '/etc/wireguard'))
WEB_DIR = Path(__file__).resolve().parent / 'web'

SETTINGS_FILE = ETC_DIR / 'settings.json'
VPN_DIR = ETC_DIR / 'vpns'
KILLSWITCH_FILE = ETC_DIR / 'killswitch.nft'
STATE_FILE = STATE_DIR / 'state.json'
EVENTS_FILE = STATE_DIR / 'events.jsonl'
HISTORY_FILE = STATE_DIR / 'history.json'

IFACE = 'wg-labtunnel'             # the one tunnel interface, used by whichever VPN is active
ACTIVE_CONF = WG_DIR / f'{IFACE}.conf'
WG_UNIT = f'wg-quick@{IFACE}.service'
SERVICE = 'lab-tunnel-manager.service'
FWMARK = 51820                     # mark on WireGuard's own encrypted packets; the kill switch lets them out
NFT_TABLE = 'lab_tunnel_manager'
SO_MARK = getattr(socket, 'SO_MARK', 36)

CHECK_IP4 = '1.1.1.1'
CHECK_IP6 = '2606:4700:4700::1111'
# Services that answer with the public IP a request comes from, asked in this order until one
# answers. Several, and of different kinds, because any one of them can be out of reach through a
# VPN that works fine: some providers refuse HTTPS to public DNS servers such as 1.1.1.1.
# Each is (server, path); the server is an IP address (needs no DNS) or a name.
IP_SERVICES = (
    (CHECK_IP4, '/cdn-cgi/trace'),
    ('cloudflare.com', '/cdn-cgi/trace'),
    ('checkip.amazonaws.com', '/'),
)
IP_BUDGET = 10                     # s for all of them together, when none answers
IP_REMEMBER = 600                  # s the one that answered is asked first; then from the top again
# DNS-over-HTTPS servers reached by IP address (Cloudflare, Google); both answer in the same JSON.
DOH_SERVERS = (('1.1.1.1', '/dns-query'), ('8.8.8.8', '/resolve'))
DNS_PROBE = 'whoami.akamai.net'    # answers with the IP of the DNS server that asked for it
INTERVALS = (5, 10, 30, 60)
HANDSHAKE_STALE = 200              # s. WireGuard re-handshakes every 2 min while traffic flows.
RECONNECT_GRACE = 45               # s after connecting before a dead tunnel is reconnected
RECONNECT_EVERY = 120              # s between automatic reconnect attempts
CONNECT_WAIT = 20                  # s a new tunnel gets to start carrying traffic
MONITOR_STUCK = 150                # s without progress before the watchdog lets systemd restart us
HISTORY_SLOT = 1800                # s per bar in the history strip (30 minutes)...
HISTORY_LEN = 60                   # ...and 60 bars: the last 30 hours
SEVERITY = {'ok': 0, 'none': 1, 'down': 2, 'leak': 3}
EVENTS_SHOWN = 15
EVENTS_KEPT = 300
SESSION_DAYS = 30
COOKIE = 'ltm_session'
ID_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,31}')
HOSTNAME_RE = re.compile(r'(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*'
                         r'[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?')

PRIVATE_V4 = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')
LOCAL_V4 = PRIVATE_V4 + ('224.0.0.0/4', '255.255.255.255')
PRIVATE_V6 = ('fc00::/7', 'fe80::/10')
LOCAL_V6 = PRIVATE_V6 + ('ff00::/8',)

log = logging.getLogger('lab-tunnel-manager')


class ConfigError(ValueError):
    """A problem with a VPN config or a request, worded for the person who has to fix it."""


# ───────────────────────────── small helpers ─────────────────────────────

def run(cmd, timeout=20, stdin=None):
    """Run a command without a shell. Never raises: returns (exit code, stdout, stderr)."""
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, encoding='utf-8',
                           errors='replace', timeout=timeout)
        return p.returncode, p.stdout, p.stderr.strip()
    except FileNotFoundError:
        return 127, '', f'{cmd[0]}: command not found'
    except subprocess.TimeoutExpired:
        return 124, '', f'{cmd[0]} took longer than {timeout}s'
    except OSError as e:
        return 126, '', f'{cmd[0]}: {e}'


def write_file(path, text, mode=0o600):
    """Write atomically: after a crash there's either the old file or the new one, never half."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f'.{path.name}.{os.getpid()}-{threading.get_ident()}.tmp')  # unique per writer
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)  # e.g. a full disk: leave no half-written leftovers
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def read_text(path):
    try:
        return path.read_text(encoding='utf-8')
    except FileNotFoundError:
        return None


def read_state():
    """state.json as a dict, whatever is (or isn't) in the file."""
    state = read_json(STATE_FILE, {})
    return state if isinstance(state, dict) else {}


def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as e:
        log.error('Could not read %s: %s', path, e)
        return default


def is_ip(text):
    """A plain IPv4 or IPv6 address. Not one with a scope ("fe80::1%eth0"): Python accepts any
    text after the %, and these addresses end up in the tunnel's config."""
    try:
        ipaddress.ip_address(text)
        return isinstance(text, str) and '%' not in text
    except ValueError:
        return False


def clip(text):
    """The start of a config line, for an error message: never enough of it to give away a key."""
    word = (text.split() or [''])[0]
    return word if len(word) <= 16 else word[:16] + '…'


def ago(seconds):
    s = int(seconds)
    if s < 60:
        return f'{s}s'
    if s < 3600:
        return f'{s // 60}m {s % 60}s'
    if s < 86400:
        return f'{s // 3600}h {s % 3600 // 60}m'
    return f'{s // 86400}d {s % 86400 // 3600}h'


def size(n):
    for unit in ('B', 'KiB', 'MiB', 'GiB'):
        if n < 1024:
            return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
        n /= 1024
    return f'{n:.1f} TiB'


def short_error(e):
    if isinstance(e, TimeoutError):
        return 'timed out'
    if isinstance(e, ssl.SSLError):
        return 'TLS error'
    if isinstance(e, OSError) and e.strerror:
        return e.strerror.lower()
    return str(e) or type(e).__name__


# systemd's notification socket, taken out of the environment at start so that child
# processes (ip, nft, systemctl...) don't inherit it.
NOTIFY_SOCKET = os.environ.pop('NOTIFY_SOCKET', None)


def sd_notify(message):
    """Tell systemd we're ready, or still alive (Type=notify, WatchdogSec=)."""
    addr = NOTIFY_SOCKET
    if not addr:
        return
    if addr.startswith('@'):
        addr = '\0' + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect(addr)
            s.sendall(message.encode())
    except OSError as e:
        log.warning('Could not notify systemd: %s', e)


# ───────────────────────────── network probes ─────────────────────────────

class _HTTPS(http.client.HTTPSConnection):
    """HTTPS to an IP address; with a name, to the site of that name at that address (the
    certificate must then be the name's). With a mark, the request leaves outside the tunnel,
    like WireGuard's own packets (only used to look up VPN server names and the home IP)."""

    def __init__(self, ip, mark, timeout, name=None):
        super().__init__(name or ip, 443, timeout=timeout, context=ssl.create_default_context())
        self._ip, self._mark = ip, mark

    def connect(self):
        family = socket.AF_INET6 if ':' in self._ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            if self._mark:
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, self._mark)
            sock.settimeout(self.timeout)
            sock.connect((self._ip, self.port))
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def https_get(ip, path, headers=None, mark=None, timeout=5, name=None):
    conn = _HTTPS(ip, mark, timeout, name)
    try:
        conn.request('GET', path, headers={'User-Agent': f'lab-tunnel-manager/{VERSION}', **(headers or {})})
        resp = conn.getresponse()
        body = resp.read(65536).decode('utf-8', 'replace')
        if resp.status != 200:
            raise OSError(0, f'HTTP {resp.status}')
        return body
    finally:
        conn.close()


def doh(host, mark=None, qtypes=(('A', 1), ('AAAA', 28))):
    """Addresses of a name, asked by DNS-over-HTTPS; [] if it has none.
    Raises OSError when none of the DOH_SERVERS could be asked."""
    last = 'no answer'
    for server, path in DOH_SERVERS:
        try:
            for qtype, rtype in qtypes:
                body = https_get(server, f'{path}?name={quote(host)}&type={qtype}',
                                 {'Accept': 'application/dns-json'}, mark=mark, timeout=4)
                reply = json.loads(body)
                if not isinstance(reply, dict) or reply.get('Status') not in (0, 3):  # 3: no such name
                    raise OSError(0, 'the DNS server could not answer')
                answers = reply.get('Answer')
                ips = [a['data'] for a in answers if isinstance(a, dict) and a.get('type') == rtype
                       and is_ip(a.get('data'))] if isinstance(answers, list) else []
                if ips:
                    return ips
            return []  # this server answered: the name has no address
        except (OSError, ValueError, http.client.HTTPException) as e:
            last = short_error(e)  # this server isn't reachable this way; ask the next one
    raise OSError(0, last)


def resolve_host(host):
    """IP address for a VPN server name, using DNS-over-HTTPS.

    Asks through the tunnel first (when one is up). Otherwise it asks outside the tunnel
    with WireGuard's mark: with the kill switch on and no tunnel, that's the only way out.
    """
    if is_ip(host):
        return host
    last = 'no answer'
    for mark in (None, FWMARK):
        try:
            ips = doh(host, mark)
        except OSError as e:
            last = short_error(e)
            continue  # this way out isn't working; try the next one
        if ips:
            return ips[0]
    raise ConfigError(f'Could not look up the VPN server "{host}" ({last}).')


def lookup(name, mark=None, timeout=4):
    """An IPv4 address of a name. Without a mark it comes from the system resolver, as for any
    program on this VM (so through the VPN's DNS when one is up). With a mark it's asked by
    DNS-over-HTTPS outside the tunnel. Raises OSError."""
    if mark:
        ips = doh(name, mark, (('A', 1),))
    else:
        code, out, _ = run(['resolvectl', 'query', '-4', '--legend=no', name], timeout=timeout)
        found = re.findall(r'(?:^|[\s:])(\d+\.\d+\.\d+\.\d+)(?=[\s%]|$)', out, re.M) if code == 0 else []
        ips = [ip for ip in found if is_ip(ip)]
    if not ips:
        raise OSError(0, f'could not look up {name}')
    return ips[0]


def ask_ip(server, path, mark=None, timeout=5):
    """Ask one service which public IP a request comes from. Returns {ip, loc, ms, to, by}: `loc`
    is the country (only Cloudflare's trace page tells; '' otherwise), `to` the address the
    request went to and `by` the service that answered."""
    asked = time.monotonic()
    to, name = (server, None) if is_ip(server) else (lookup(server, mark, min(timeout, 4)), server)
    start = time.monotonic()
    body = https_get(to, path, mark=mark, timeout=max(1.0, timeout - (start - asked)), name=name)
    data = dict(line.split('=', 1) for line in body.splitlines() if '=' in line)
    ip = data.get('ip', body).strip()
    if not is_ip(ip):
        raise OSError(0, f'unexpected answer from {server}')
    return {'ip': ip, 'loc': data.get('loc', ''), 'ms': round((time.monotonic() - start) * 1000),
            'to': to, 'by': f'{server}{path}'.rstrip('/')}


# The one of IP_SERVICES that is asked first, and until when (monotonic clock): the one that
# answered when an earlier one didn't, so a blocked one isn't tried again at every check.
_asked_first = (0, 0.0)


def public_ip(mark=None, budget=IP_BUDGET):
    """The public IP this VM's traffic comes from, from the first of IP_SERVICES that answers:
    {ip, loc, ms, to, by}. Raises OSError, saying why, when none answers within `budget` seconds.
    With a mark the question leaves outside the tunnel (only used for the home IP)."""
    global _asked_first
    first = _asked_first[0] if not mark and time.monotonic() < _asked_first[1] else 0
    deadline = time.monotonic() + budget
    errors = []
    for server, path in IP_SERVICES[first:] + IP_SERVICES[:first]:
        left = deadline - time.monotonic()
        if errors and left < 1:
            break
        try:
            answer = ask_ip(server, path, mark, timeout=min(5.0, max(1.0, left)))
        except Exception as e:  # blocked, down or not answering: the next one may still work
            errors.append(short_error(e))
            log.debug('%s did not tell the public IP: %s', server, errors[-1])
            continue
        if errors and not mark:  # not the one asked first: ask this one first for a while
            _asked_first = (IP_SERVICES.index((server, path)), time.monotonic() + IP_REMEMBER)
        return answer
    raise OSError(0, ', '.join(dict.fromkeys(errors)) or 'no answer')


def ip_json(*args):
    code, out, _ = run(['ip', '-j', *args], timeout=5)
    if code != 0:
        return []
    try:
        return json.loads(out or '[]')
    except ValueError:
        return []


def route_dev(dst):
    """Interface that traffic to `dst` would leave through (None if there's no route)."""
    routes = ip_json('route', 'get', dst)
    return routes[0].get('dev') if routes else None


def link_exists(name):
    return bool(ip_json('link', 'show', 'dev', name))


def wg_peer():
    """The tunnel's VPN server as WireGuard sees it: {endpoint, handshake (unix time or None), rx, tx}.
    None if the tunnel doesn't exist."""
    code, out, _ = run(['wg', 'show', IFACE, 'dump'], timeout=5)
    lines = out.splitlines() if code == 0 else []
    # line 1 is the interface itself (it holds the private key: not used); line 2 is the peer
    f = lines[1].split('\t') if len(lines) >= 2 else []
    if len(f) < 7 or not (f[4] + f[5] + f[6]).isdigit():
        return None
    return {'endpoint': f[2] if f[2] != '(none)' else None, 'handshake': int(f[4]) or None,
            'rx': int(f[5]), 'tx': int(f[6])}


def handshake_age():
    """Seconds since the last handshake with the VPN server, or None if there never was one."""
    peer = wg_peer()
    return max(0, int(time.time()) - peer['handshake']) if peer and peer['handshake'] else None


def dns_probe():
    """Look up whoami.akamai.net through the system resolver.
    Returns (resolver IP, link the answer came through, error)."""
    code, out, err = run(['resolvectl', 'query', '--cache=no', DNS_PROBE], timeout=10)
    first = out.strip().splitlines()[0] if code == 0 and out.strip() else ''
    if ':' not in first:
        if 'resolve1' in err:  # D-Bus can't reach systemd-resolved
            return None, None, 'systemd-resolved is not running'
        return None, None, (err or 'no answer').splitlines()[-1].split(': ')[-1]
    value = first.split(':', 1)[1].split()
    ip, _, link = value[0].partition('%') if value else ('', '', '')
    m = re.search(r'-- link: (\S+)', first)
    return ip or None, (m.group(1) if m else link) or None, None


def killswitch_loaded():
    """The kill switch is in place: its output chain drops by default, and the output, forward
    (containers) and input chains still have their rules. A flushed or deleted chain counts as
    missing, so the rules get loaded again."""
    code, out, _ = run(['nft', 'list', 'table', 'inet', NFT_TABLE], timeout=5)
    return (code == 0 and re.search(r'hook output .*policy drop', out) is not None
            and 'hook forward' in out and 'hook input' in out
            and out.count(f'oifname "{IFACE}" accept') >= 2 and out.count('admin-prohibited') >= 2
            and out.count(f'iifname "{IFACE}" ct state new drop') >= 2)


def killswitch_off_loaded():
    """The "off" variant is loaded: our table is there (guarding the page), without the output chain."""
    code, out, _ = run(['nft', 'list', 'table', 'inet', NFT_TABLE], timeout=5)
    return code == 0 and 'hook input' in out and 'hook output' not in out


def load_killswitch():
    code, _, err = run(['nft', '-f', str(KILLSWITCH_FILE)], timeout=15)
    return code == 0, err


def list_interfaces():
    """Interfaces and their addresses (no loopback, link-local or container veths), plus the LAN IP."""
    internet = route_dev(CHECK_IP4)
    default = next((r.get('dev') for r in ip_json('route', 'show', 'default')), None)
    result, lan = [], ''
    for link in ip_json('addr', 'show'):
        name = link.get('ifname', '')
        if not name or name == 'lo' or name.startswith('veth'):
            continue
        addrs = [f'{a["local"]}/{a["prefixlen"]}' for a in link.get('addr_info', [])
                 if a.get('scope') != 'link' and 'local' in a]
        if name == IFACE:
            role = 'VPN tunnel'
        elif name == default:
            role = 'LAN'
        elif name.startswith(('docker', 'br-')):
            role = 'Docker'
        else:
            role = 'Network'
        if name == default and not lan:
            lan = next((a.split('/')[0] for a in addrs if '.' in a), '')
        flags = link.get('flags', [])
        result.append({'name': name, 'role': role, 'addrs': addrs, 'internet': name == internet,
                       'up': 'UP' in flags and 'LOWER_UP' in flags})
    return result, lan


def lan_subnet():
    default = next((r.get('dev') for r in ip_json('route', 'show', 'default')), None)
    for link in ip_json('addr', 'show', 'dev', default) if default else []:
        for a in link.get('addr_info', []):
            if a.get('family') == 'inet':
                return str(ipaddress.ip_interface(f'{a["local"]}/{a["prefixlen"]}').network)
    return None


def live_stats():
    """What the page shows under "Live" for the connected VPN (the page turns times into "ago")."""
    peer = wg_peer()
    if not peer:
        return None
    return {'handshake': peer['handshake'], 'endpoint': peer['endpoint'],
            'received': size(peer['rx']), 'sent': size(peer['tx'])}


# ───────────────────────────── leak checks ─────────────────────────────

def leak_checks(connected, home_ip, killswitch_on=True):
    """Run every check once. `connected` says whether a VPN is supposed to be up.

    Each check is {id, name, level, text, how}; level is ok, warn (not working, but nothing
    leaks) or fail (a leak, or the kill switch is off). The overall level is leak, down
    (VPN not working), none (no VPN chosen) or ok.
    """
    checks = []

    def add(cid, name, level, text, how):
        checks.append({'id': cid, 'name': name, 'level': level, 'text': text, 'how': how})

    # Kill switch
    how = f'nft table inet {NFT_TABLE}'
    if not killswitch_on:
        add('killswitch', 'Kill switch', 'fail', 'Turned OFF on this page: if the VPN drops, traffic leaves without it', how)
    elif killswitch_loaded():
        add('killswitch', 'Kill switch', 'ok', 'On: nothing can leave except through the tunnel', how)
    else:
        add('killswitch', 'Kill switch', 'fail', 'OFF: traffic could leave without the VPN', how)

    # Tunnel and public IP. The request for the public IP goes first: it also makes WireGuard
    # renew its session if it was idle, so the handshake age read after it is fresh.
    up = link_exists(IFACE)
    dev = route_dev(CHECK_IP4)
    try:
        t, err = public_ip(), None
    except Exception as e:  # any failure here means "no internet", which is a result, not a crash
        t, err = None, short_error(e)
    hs = handshake_age() if up else None

    how = f'wg show · ip route get {CHECK_IP4}'
    if not connected:
        add('tunnel', 'Tunnel', 'warn', 'No VPN connected, so the internet is blocked', how)
    elif not up:
        add('tunnel', 'Tunnel', 'warn', f'{IFACE} is down', how)
    elif hs is None:
        add('tunnel', 'Tunnel', 'warn', 'No answer from the VPN server yet', how)
    elif hs > HANDSHAKE_STALE:
        add('tunnel', 'Tunnel', 'warn', f'No answer from the VPN server for {ago(hs)}', how)
    elif dev != IFACE:
        add('tunnel', 'Tunnel', 'warn', f'Internet traffic is routed via {dev or "nothing"}, not the tunnel', how)
    else:
        add('tunnel', 'Tunnel', 'ok', f'VPN server answered {ago(hs)} ago', how)

    how = t['by'] if t else ' · '.join(server for server, _ in IP_SERVICES)
    public = None
    if t:
        public = {'ip': t['ip'], 'where': t['loc']}
        if home_ip and t['ip'] == home_ip:
            add('ip', 'Public IP', 'fail', f'{t["ip"]} is your home IP: traffic is leaving without the VPN', how)
        elif route_dev(t['to']) != IFACE:  # the route of the request that was answered
            add('ip', 'Public IP', 'fail', f'Reached the internet outside the tunnel as {t["ip"]}', how)
        else:
            where = f' · exit in {t["loc"]}' if t['loc'] else ''
            extra = ' · not your home IP' if home_ip else ''
            add('ip', 'Public IP', 'ok', f'{t["ip"]}{where} · {t["ms"]} ms{extra}', how)
    elif connected:
        add('ip', 'Public IP', 'warn', f'No internet through the VPN ({err})', how)
    else:
        add('ip', 'Public IP', 'ok', 'Blocked, as it should be without a VPN', how)

    # DNS
    how = f'resolvectl query {DNS_PROBE}'
    resolver, link, err = dns_probe()
    if resolver:
        if home_ip and resolver == home_ip:
            add('dns', 'DNS', 'fail', f'Lookups come from your home IP {resolver}', how)
        elif link and link != IFACE:
            add('dns', 'DNS', 'fail', f'Answered via {link}, outside the tunnel (resolver {resolver})', how)
        elif not link and not connected:
            add('dns', 'DNS', 'fail', f'Answered without a VPN (resolver {resolver})', how)
        else:
            add('dns', 'DNS', 'ok', f'Answered through the tunnel · resolver {resolver}', how)
    elif connected:
        add('dns', 'DNS', 'warn', f'Lookups are failing ({err})', how)
    else:
        add('dns', 'DNS', 'ok', 'Blocked, as it should be without a VPN', how)

    # IPv6
    how = f'[{CHECK_IP6}]/cdn-cgi/trace'
    dev6 = route_dev(CHECK_IP6)
    try:
        t6 = ask_ip(CHECK_IP6, '/cdn-cgi/trace', timeout=4)
    except Exception:  # unreachable is the expected, safe outcome
        t6 = None
    if not t6:
        add('ipv6', 'IPv6', 'ok', 'No IPv6 traffic outside the tunnel', how)
    elif dev6 == IFACE:
        add('ipv6', 'IPv6', 'ok', f'Goes through the tunnel as {t6["ip"]}', how)
    else:
        add('ipv6', 'IPv6', 'fail', f'Reached the internet outside the tunnel as {t6["ip"]}', how)

    # Turned off on purpose isn't a leak by itself (the page shows it in red); real leaks still count.
    levels = {c['level'] for c in checks if killswitch_on or c['id'] != 'killswitch'}
    if 'fail' in levels:
        level = 'leak'
    elif not connected:
        level = 'none'
    else:
        level = 'down' if 'warn' in levels else 'ok'
    return {'at': time.time(), 'level': level, 'publicIp': public, 'checks': checks}


# ───────────────────────────── WireGuard configs ─────────────────────────────

@dataclass
class WgConfig:
    private_key: str
    addresses: list
    dns: list
    peer_key: str
    allowed_ips: list
    host: str
    port: int
    mtu: int | None = None
    listen_port: int | None = None
    preshared_key: str | None = None
    keepalive: int | None = None


SECTION_KEYS = {
    'interface': {'privatekey', 'address', 'dns', 'mtu', 'listenport'},
    'peer': {'publickey', 'presharedkey', 'allowedips', 'endpoint', 'persistentkeepalive'},
}
MULTI_KEYS = {'address', 'dns', 'allowedips'}
REMOVED_KEYS = {'preup': 'scripts', 'postup': 'scripts', 'predown': 'scripts', 'postdown': 'scripts',
                'table': 'routing', 'fwmark': 'routing', 'saveconfig': 'saveconfig',
                'includedapplications': 'apps', 'excludedapplications': 'apps'}
REMOVED_NOTES = {
    'scripts': 'Removed PreUp/PostUp/PreDown/PostDown lines: they would run as root, '
               'and Lab Tunnel Manager has its own kill switch.',
    'routing': 'Removed Table/FwMark lines: Lab Tunnel Manager sets up the routing itself.',
    'saveconfig': 'Removed SaveConfig: Lab Tunnel Manager keeps the config exactly as saved.',
    'apps': 'Removed IncludedApplications/ExcludedApplications: they only apply in the Android app.',
}
EVERYTHING = {4: ipaddress.ip_network('0.0.0.0/0'), 6: ipaddress.ip_network('::/0')}


def check_key(value, label):
    try:
        if len(base64.b64decode(value, validate=True)) == 32:
            return value
    except ValueError:
        pass
    raise ConfigError(f'{label} is not a valid WireGuard key (44 characters ending in "=").')


def parse_endpoint(value):
    m = re.fullmatch(r'\[([0-9A-Fa-f:.]+)\]:(\d{1,5})|([^\[\]:\s]+):(\d{1,5})', value)
    if m:
        host, port = m.group(1) or m.group(3), int(m.group(2) or m.group(4))
        if 1 <= port <= 65535 and (is_ip(host) or (m.group(3) and HOSTNAME_RE.fullmatch(host))):
            return host, port
    raise ConfigError(f'Endpoint "{value}" should be server:port, like vpn.example.com:51820.')


def parse_wg(text):
    """Check a wg-quick config. Returns (WgConfig, notes); raises ConfigError with a fixable message."""
    if len(text) > 32_000:
        raise ConfigError('That is too long to be a WireGuard config.')
    sections, removed = [], set()
    for n, raw in enumerate(text.lstrip('\ufeff').splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('['):
            name = line[1:-1].strip().lower() if line.endswith(']') else ''
            if name not in SECTION_KEYS:
                raise ConfigError(f'Line {n}: "{clip(line)}" is not [Interface] or [Peer].')
            sections.append((name, {}))
            continue
        label, eq, value = line.partition('=')
        label, value = label.strip(), value.strip()
        key = label.lower()
        if not eq or not key:
            raise ConfigError(f'Line {n}: expected "Name = value", got "{clip(line)}".')
        if not sections:
            raise ConfigError(f'Line {n}: settings must come after [Interface] or [Peer].')
        if key in REMOVED_KEYS:
            if value:
                removed.add(REMOVED_KEYS[key])
            continue
        section, values = sections[-1]
        if key not in SECTION_KEYS[section]:
            raise ConfigError(f'Line {n}: unknown setting "{clip(label)}" in [{section.capitalize()}].')
        if not value:
            continue  # "DNS =" means no DNS, like wg-quick
        if key in values and key not in MULTI_KEYS:
            raise ConfigError(f'Line {n}: "{label}" is set twice.')
        values.setdefault(key, []).append(value)

    ifaces = [v for s, v in sections if s == 'interface']
    peers = [v for s, v in sections if s == 'peer']
    if len(ifaces) != 1:
        raise ConfigError('The config needs exactly one [Interface] section.')
    if not peers:
        raise ConfigError('The config has no [Peer] section, so there is no VPN server to connect to.')
    if len(peers) > 1:
        raise ConfigError('The config has more than one [Peer]. Lab Tunnel Manager supports one VPN server per config.')
    iface, peer = ifaces[0], peers[0]
    notes = [REMOVED_NOTES[r] for r in sorted(removed)]

    def one(d, key, label):
        if key not in d:
            raise ConfigError(f'{label} is missing.')
        return d[key][0]

    def listed(d, key, sep=r'[,\s]+'):  # wg-quick splits Address and DNS on commas and spaces
        return [x for v in d.get(key, []) for x in re.split(sep, v) if x]

    def number(d, key, label, low, high):
        if key not in d:
            return None
        v = d[key][0]
        if not re.fullmatch(r'[0-9]{1,6}', v) or not low <= int(v) <= high:
            raise ConfigError(f'{label} must be a number from {low} to {high}.')
        return int(v)

    addresses = []
    for a in listed(iface, 'address'):
        try:
            if '%' in a:
                raise ValueError(a)
            addresses.append(str(ipaddress.ip_interface(a)))
        except ValueError:
            raise ConfigError(f'Address "{clip(a)}" is not a valid address like 10.66.0.2/32.') from None
    if not addresses:
        raise ConfigError('Address in [Interface] is missing.')

    dns = listed(iface, 'dns')
    for d in dns:
        if not is_ip(d) and not HOSTNAME_RE.fullmatch(d):
            raise ConfigError(f'DNS entry "{d}" is not an IP address or a search domain.')
    if not any(is_ip(d) for d in dns):
        dns = ['1.1.1.1', '1.0.0.1'] + dns
        notes.append('The config had no DNS server, so Lab Tunnel Manager added Cloudflare (1.1.1.1). '
                     'Lookups still go through the VPN.')

    nets = []
    for a in listed(peer, 'allowedips', sep=r'\s*,\s*'):  # wg itself wants commas here
        try:
            nets.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            raise ConfigError(f'AllowedIPs entry "{a}" is not a valid range.') from None
    for version, everything in EVERYTHING.items():
        # "0.0.0.0/1, 128.0.0.0/1" and the like also mean everything: write it the usual way
        family = [n for n in nets if n.version == version]
        if everything not in family and list(ipaddress.collapse_addresses(family)) == [everything]:
            nets = [n for n in nets if n.version != version] + [everything]
            notes.append(f'AllowedIPs: replaced the ranges that together cover all of IPv{version} with {everything}.')
    allowed = list(dict.fromkeys(str(n) for n in sorted(nets, key=lambda n: n.version)))
    if '0.0.0.0/0' not in allowed:
        raise ConfigError('AllowedIPs must include 0.0.0.0/0 so that all traffic goes through the VPN. '
                          'With anything less, the kill switch would block the rest.')
    if '::/0' not in allowed:
        notes.append('AllowedIPs has no ::/0, so IPv6 traffic will be blocked (IPv4 works normally).')

    keepalive = peer.get('persistentkeepalive', ['off'])[0]
    host, port = parse_endpoint(one(peer, 'endpoint', 'Endpoint in [Peer]'))
    conf = WgConfig(
        private_key=check_key(one(iface, 'privatekey', 'PrivateKey in [Interface]'), 'PrivateKey'),
        addresses=addresses,
        dns=dns,
        peer_key=check_key(one(peer, 'publickey', 'PublicKey in [Peer]'), 'PublicKey'),
        allowed_ips=allowed,
        host=host,
        port=port,
        mtu=number(iface, 'mtu', 'MTU', 576, 9000),
        listen_port=number(iface, 'listenport', 'ListenPort', 1, 65535),
        preshared_key=check_key(peer['presharedkey'][0], 'PresharedKey') if 'presharedkey' in peer else None,
        keepalive=None if keepalive.lower() == 'off' else number(peer, 'persistentkeepalive',
                                                                 'PersistentKeepalive', 0, 65535) or None,
    )
    return conf, notes


def render_wg(c, endpoint_ip=None, header=''):
    """wg-quick config text. With endpoint_ip it's the live copy for wg-quick: the server name is
    pinned to an IP (no DNS needed to connect) and our FwMark is set for the kill switch."""
    live = endpoint_ip is not None
    host = endpoint_ip if live else c.host
    lines = [header] if header else []
    lines += ['[Interface]', f'PrivateKey = {c.private_key}', f'Address = {", ".join(c.addresses)}',
              f'DNS = {", ".join(c.dns)}']
    if c.mtu:
        lines.append(f'MTU = {c.mtu}')
    if c.listen_port:
        lines.append(f'ListenPort = {c.listen_port}')
    if live:
        lines.append(f'FwMark = {FWMARK}')
    lines += ['', '[Peer]', f'PublicKey = {c.peer_key}']
    if c.preshared_key:
        lines.append(f'PresharedKey = {c.preshared_key}')
    lines.append(f'AllowedIPs = {", ".join(c.allowed_ips)}')
    lines.append(f'Endpoint = {f"[{host}]" if ":" in host else host}:{c.port}')
    if c.keepalive:
        lines.append(f'PersistentKeepalive = {c.keepalive}')
    return '\n'.join(lines) + '\n'


def vpn_file(vid):
    if not isinstance(vid, str) or not ID_RE.fullmatch(vid):
        raise ConfigError('Unknown VPN.')
    return VPN_DIR / f'{vid}.conf'


def read_vpn(vid):
    """(name, WgConfig, meta) of a saved VPN."""
    text = read_text(vpn_file(vid))
    if text is None:
        raise ConfigError('That VPN no longer exists.')
    meta = dict(re.findall(r'^# (Name|Added|Own public key): (.*)$', text, re.M))
    return meta.get('Name', vid), parse_wg(text)[0], meta


def list_vpns():
    vpns = []
    for path in sorted(VPN_DIR.glob('*.conf')):
        if not ID_RE.fullmatch(path.stem):
            continue
        try:
            name, conf, meta = read_vpn(path.stem)
            vpns.append({'id': path.stem, 'name': name, 'conf': conf, 'meta': meta, 'error': None})
        except (ConfigError, OSError) as e:
            names = re.findall(r'^# Name: (.*)$', read_text(path) or '', re.M)
            vpns.append({'id': path.stem, 'name': names[0] if names else path.stem, 'error': str(e)})
    return vpns


def save_vpn(name, text, replace=None):
    """Check and save a VPN config. Returns (id, notes)."""
    name = ' '.join(str(name or '').split())
    if not 1 <= len(name) <= 40:
        raise ConfigError('Give the VPN a name (up to 40 characters).')
    if not isinstance(text, str) or not text.strip():
        raise ConfigError('Paste the WireGuard config, or choose the .conf file.')
    conf, notes = parse_wg(text)
    others = {v['id']: v['name'] for v in list_vpns() if v['id'] != replace}
    if name.lower() in (n.lower() for n in others.values()):
        raise ConfigError(f'There is already a VPN called "{name}".')
    if replace:
        if not vpn_file(replace).exists():
            raise ConfigError('That VPN no longer exists.')
        vid = replace
    else:
        base = re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:24] or 'vpn'
        vid, n = base, 2
        while vid in others:
            vid, n = f'{base}-{n}', n + 1
    header = [f'# Name: {name}', f'# Added: {time.strftime("%Y-%m-%d %H:%M")}']
    code, out, _ = run(['wg', 'pubkey'], stdin=conf.private_key + '\n', timeout=5)
    if code == 0 and out.strip():
        header.append(f'# Own public key: {out.strip()}')
    write_file(vpn_file(vid), render_wg(conf, header='\n'.join(header)))
    return vid, notes


def same_config(a, b):
    """Do two config texts make the same tunnel? (Comments and formatting don't matter.)"""
    try:
        return parse_wg(a)[0] == parse_wg(b)[0]
    except (ConfigError, TypeError):
        return False


# ───────────────────────────── kill switch rules ─────────────────────────────

def killswitch_rules(port, allowed, enabled=True):
    """nftables rules: nothing leaves for the internet except through the tunnel.

    Allowed out: the tunnel itself, WireGuard's own encrypted packets (marked), the local
    network (but not its DNS servers), DHCP, and answers to connections made to this VM.
    Everything else is rejected, so a dropped tunnel means no internet instead of a leak.
    Forwarded traffic (Docker containers) gets the same treatment. Nothing on the VPN side
    can open a connection to this VM or its containers, and the web page's port only
    accepts the allowed ranges.

    With enabled=False (kill switch turned off on the page) nothing outgoing is blocked;
    only the inbound protection above stays.
    """
    nets = [ipaddress.ip_network(n) for n in allowed]
    web = []
    for family, sel, version in (('ipv4', 'ip', 4), ('ipv6', 'ip6', 6)):
        group = [str(n) for n in nets if n.version == version]
        if any(n.endswith('/0') for n in group):
            web.append(f'meta nfproto {family} tcp dport {port} accept')
        elif group:
            web.append(f'{sel} saddr {{ {", ".join(group)} }} tcp dport {port} accept')

    def s(items):
        return ', '.join(items)

    leaving = f"""\
		# no DNS through the local network: lookups must go through the tunnel
		ip daddr {{ {s(PRIVATE_V4)} }} udp dport 53 reject
		ip daddr {{ {s(PRIVATE_V4)} }} tcp dport {{ 53, 853 }} reject
		ip6 daddr {{ {s(PRIVATE_V6)} }} udp dport 53 reject
		ip6 daddr {{ {s(PRIVATE_V6)} }} tcp dport {{ 53, 853 }} reject
		# the local network itself is fine (SSH, this page, the router)
		ip daddr {{ {s(LOCAL_V4)} }} accept
		ip6 daddr {{ {s(LOCAL_V6)} }} accept
		# everything else would reach the internet without the VPN
		reject with icmpx type admin-prohibited"""
    web_rules = ''.join(f'\n\t\t{rule}' for rule in web)
    if not enabled:
        return f"""\
table inet {NFT_TABLE}
delete table inet {NFT_TABLE}

table inet {NFT_TABLE} {{
	# kill switch turned OFF on the page: outgoing traffic is not blocked
	chain forward {{
		type filter hook forward priority 0; policy accept;
		iifname "{IFACE}" ct state new drop
	}}

	chain input {{
		type filter hook input priority 0; policy accept;
		iifname "{IFACE}" ct state new drop
		iifname "lo" tcp dport {port} accept{web_rules}
		tcp dport {port} drop
	}}
}}
"""
    return f"""\
#!/usr/sbin/nft -f
# Lab Tunnel Manager kill switch, written by "lab-tunnel-manager setup": edits here are overwritten.
# Loaded at boot by lab-tunnel-manager-killswitch.service, before the network comes up.

table inet {NFT_TABLE}
delete table inet {NFT_TABLE}

table inet {NFT_TABLE} {{
	chain output {{
		type filter hook output priority 0; policy drop;
		oifname "lo" accept
		oifname "{IFACE}" accept
		# WireGuard's own encrypted packets to the VPN server
		meta mark {FWMARK} accept
		# answers to connections made to this VM (SSH, this page)
		ct direction reply accept
		# DHCP (from the client ports, which only root can use) and IPv6 neighbour discovery
		udp sport 68 udp dport 67 accept
		udp sport 546 udp dport 547 accept
		icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
{leaving}
	}}

	chain forward {{
		type filter hook forward priority 0; policy accept;
		# nothing on the VPN side may open connections to containers
		iifname "{IFACE}" ct state new drop
		oifname "{IFACE}" accept
		ct direction reply accept
{leaving}
	}}

	chain input {{
		type filter hook input priority 0; policy accept;
		# nothing on the VPN side may open connections to this VM (SSH, this page...)
		iifname "{IFACE}" ct state new drop
		# the web page: only from the allowed ranges
		iifname "lo" tcp dport {port} accept{web_rules}
		tcp dport {port} drop
	}}
}}
"""


# ───────────────────────────── settings and passwords ─────────────────────────────

def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return {'salt': salt.hex(), 'hash': digest.hex()}


def password_matches(password, stored):
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(stored['salt']), n=2 ** 14, r=8, p=1)
    return hmac.compare_digest(digest.hex(), stored['hash'])


def parse_ranges(text):
    """'192.168.1.0/24, 10.0.0.5 all' -> ['10.0.0.5/32', '192.168.1.0/24', '0.0.0.0/0', '::/0']."""
    nets = []
    for token in re.split(r'[\s,]+', text.strip()):
        if not token:
            continue
        if token.lower() in ('all', 'any'):
            nets += [ipaddress.ip_network('0.0.0.0/0'), ipaddress.ip_network('::/0')]
            continue
        if token in ('0.0.0.0', '::'):
            token += '/0'
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            raise ValueError(f'"{token}" is not an IP address or range like 192.168.1.0/24.') from None
    if not nets:
        raise ValueError('Enter at least one range.')
    collapsed = []
    for version in (4, 6):
        collapsed += ipaddress.collapse_addresses(n for n in nets if n.version == version)
    return [str(n) for n in collapsed]


def load_settings():
    s = read_json(SETTINGS_FILE, None)
    if not isinstance(s, dict) or not all(s.get(k) for k in ('port', 'allowed', 'password', 'secret')):
        raise SystemExit(f'{SETTINGS_FILE} is missing or incomplete. Run: sudo lab-tunnel-manager setup')
    return s


# ───────────────────────────── the service ─────────────────────────────

class App:
    def __init__(self, settings):
        self.settings = settings
        self.allowed = [ipaddress.ip_network(n) for n in settings['allowed']]
        self.secret = bytes.fromhex(settings['secret'])
        self.lock = threading.RLock()       # guards the fields below; held only briefly
        self.op_lock = threading.Lock()     # one tunnel change or check run at a time
        self.login_lock = threading.Lock()  # failed logins are slowed down one at a time
        self.wake = threading.Event()
        state = read_state()
        active = state.get('active')
        self.active = active if isinstance(active, str) and ID_RE.fullmatch(active) else None
        self.interval = state.get('interval') if state.get('interval') in INTERVALS else 10
        # Off only if it was turned off on purpose; anything unclear means on.
        self.killswitch_on = state.get('killswitch') is not False
        self.ks_lock = threading.Lock()     # one kill switch change at a time
        self.switching = None
        self.result = None
        self.history = self._load_history()  # slot number -> {slot, level, fails, checks}
        self.events = collections.deque(self._load_events(), maxlen=EVENTS_SHOWN)
        self.vpns = []
        self.interfaces = []
        self.lan = ''
        self.live = None
        # These three are on the monotonic clock: setting the VM's clock must not stop the checks.
        self.connected_at = time.monotonic()
        self.last_reconnect = float('-inf')
        self.next_check = 0.0
        self.last_level = None
        self.last_fails = ''
        self.killswitch_ok = None
        self.beat = time.monotonic()        # the monitor's last sign of life, for the watchdog

    # ── state, events ──

    def _load_events(self):
        lines = (read_text(EVENTS_FILE) or '').splitlines()
        self.event_lines = len(lines)
        self._trim_events()
        events = []
        for line in lines[-EVENTS_SHOWN:]:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and isinstance(e.get('at'), (int, float)) and isinstance(e.get('text'), str):
                events.append(e)
        return events

    # ── history: the worst result per 30-minute slot, kept for 30 hours (also across restarts) ──

    def _load_history(self):
        now = int(time.time() // HISTORY_SLOT)
        history = {}
        saved = read_json(HISTORY_FILE, [])
        for h in saved if isinstance(saved, list) else []:
            try:
                if now - HISTORY_LEN < h['slot'] <= now and h['level'] in SEVERITY:
                    history[int(h['slot'])] = {'slot': int(h['slot']), 'level': h['level'],
                                               'fails': str(h.get('fails', '')), 'checks': int(h.get('checks', 1))}
            except (KeyError, TypeError, ValueError):
                continue  # one bad entry doesn't cost the rest
        return history

    def _add_to_history(self, at, level, fails):
        """Count a check in its slot. Caller holds self.lock. True if the file should be saved:
        a new slot started, or the slot got worse (so a crash right after still leaves a trace)."""
        slot = int(at // HISTORY_SLOT)
        h = self.history.get(slot)
        if h is None:
            self.history[slot] = {'slot': slot, 'level': level, 'fails': fails, 'checks': 1}
            for k in [k for k in self.history if not slot - HISTORY_LEN < k <= slot]:
                del self.history[k]  # too old, or "from the future" after the clock was set back
            return True
        h['checks'] += 1
        if SEVERITY[level] > SEVERITY[h['level']]:
            h['level'], h['fails'] = level, fails
            return True
        if level == 'leak' and fails and fails not in h['fails']:
            h['fails'] = ', '.join(dict.fromkeys(h['fails'].split(', ') + fails.split(', ')))
            return True
        return False

    def _save_history(self):
        with self.lock:
            data = json.dumps(sorted(self.history.values(), key=lambda h: h['slot']))
            try:
                write_file(HISTORY_FILE, data + '\n')
            except OSError as e:
                log.error('Could not save %s: %s', HISTORY_FILE, e)

    def _trim_events(self):
        """Keep the event file small: once it has twice EVENTS_KEPT lines, cut it to the last EVENTS_KEPT."""
        if self.event_lines <= 2 * EVENTS_KEPT:
            return
        try:
            lines = (read_text(EVENTS_FILE) or '').splitlines()[-EVENTS_KEPT:]
            write_file(EVENTS_FILE, '\n'.join(lines) + '\n')
            self.event_lines = len(lines)
        except OSError as e:
            log.error('Could not trim %s: %s', EVENTS_FILE, e)

    def event(self, level, text):
        """Something the person should see on the page (and in the journal)."""
        e = {'at': time.time(), 'level': level, 'text': text}
        {'fail': log.error, 'warn': log.warning}.get(level, log.info)('%s', text)
        with self.lock:
            self.events.append(e)
            try:
                with open(EVENTS_FILE, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(e) + '\n')
                self.event_lines += 1
            except OSError as err:
                log.error('Could not write %s: %s', EVENTS_FILE, err)
            self._trim_events()

    def save_state(self):
        with self.lock:  # one writer at a time, so an older state can never overwrite a newer one
            try:
                write_file(STATE_FILE, json.dumps({'active': self.active, 'interval': self.interval,
                                                   'killswitch': self.killswitch_on}) + '\n')
            except OSError as e:
                log.error('Could not save %s: %s', STATE_FILE, e)

    def set_active(self, vid):
        with self.lock:
            self.active = vid
        self.save_state()

    def refresh_vpns(self):
        vpns = list_vpns()
        with self.lock:
            self.vpns = vpns

    def vpn_name(self, vid):
        with self.lock:
            return next((v['name'] for v in self.vpns if v['id'] == vid), vid)

    # ── background loop ──

    def start(self):
        self.refresh_vpns()
        self.event('info', f'Lab Tunnel Manager {VERSION} started')
        self.beat = time.monotonic()
        threading.Thread(target=self.killswitch_loop, name='killswitch', daemon=True).start()
        threading.Thread(target=self.monitor, name='monitor', daemon=True).start()

    def killswitch_loop(self):
        """Every 2 seconds, whatever else is going on: put the kill switch back if it's gone.
        Also feeds systemd's watchdog, as long as the monitor below isn't stuck either."""
        while True:
            self.guard(self.heal_killswitch)
            if time.monotonic() - self.beat < MONITOR_STUCK:
                sd_notify('WATCHDOG=1')
            time.sleep(2)

    def monitor(self):
        """Leak checks every `interval` seconds, and reconnecting a dead tunnel."""
        with self.op_lock:
            self.guard(self.reconcile)
        while True:
            self.beat = time.monotonic()
            if time.monotonic() >= self.next_check and self.op_lock.acquire(blocking=False):
                try:
                    self.guard(self.run_checks)
                    self.guard(self.auto_reconnect)
                finally:
                    self.op_lock.release()
            self.beat = time.monotonic()
            self.wake.wait(2)
            self.wake.clear()

    @staticmethod
    def guard(fn):
        """Run one step of the loop; a bug in one step must never stop the loop."""
        try:
            fn()
        except Exception:
            log.exception('%s failed', fn.__name__)

    def reconcile(self):
        """After a restart or reboot, make the tunnel match the saved state: the chosen VPN
        runs, or (with no VPN chosen) no tunnel at all."""
        if self.active and not vpn_file(self.active).exists():
            self.event('fail', 'The VPN that was in use has been deleted. Connect another VPN.')
            self.set_active(None)
        running = run(['systemctl', 'is-active', '--quiet', WG_UNIT])[0] == 0 and link_exists(IFACE)
        if not self.active:
            if running or ACTIVE_CONF.exists():
                log.warning('A tunnel was set up although no VPN is chosen; stopping it')
                tunnel_off()
            return
        if running and live_vpn_id() == self.active:
            log.info('Tunnel for %s is already up', self.active)
            return
        try:
            self.connect(self.active, why='start')
        except ConfigError:
            pass  # already reported; the monitor keeps trying

    def heal_killswitch(self, toggled=False):
        """Make the loaded rules match the choice on the page: the kill switch, or (turned off)
        just the protection of this page. Runs every 2 seconds, and right after a toggle."""
        with self.ks_lock:
            if self.killswitch_on:
                self._heal_on(toggled)
            else:
                self._heal_off()

    def _heal_off(self):
        if killswitch_off_loaded():
            self.killswitch_ok = True
            return
        rules = killswitch_rules(self.settings['port'], self.settings['allowed'], enabled=False)
        code, _, err = run(['nft', '-f', '/dev/stdin'], stdin=rules, timeout=15)
        if code != 0 and self.killswitch_ok is not False:
            log.error('Could not load the rules for a turned-off kill switch: %s', err)
        self.killswitch_ok = code == 0

    def _heal_on(self, toggled):
        if killswitch_loaded():
            self.killswitch_ok = True
            return
        loaded, err = load_killswitch()
        if not loaded:  # the file is missing or broken: rebuild the rules from the settings
            rules = killswitch_rules(self.settings['port'], self.settings['allowed'])
            code, _, err2 = run(['nft', '-f', '/dev/stdin'], stdin=rules, timeout=15)
            if code == 0:
                loaded = True
                log.error('%s could not be loaded (%s), so the kill switch was rebuilt from the settings',
                          KILLSWITCH_FILE, err)
                try:
                    write_file(KILLSWITCH_FILE, rules)  # so it loads at the next boot too
                except OSError as e:
                    log.error('Could not write %s: %s', KILLSWITCH_FILE, e)
            else:
                err = err2 or err
        if loaded:
            if not toggled:
                self.event('warn', 'The kill switch rules were missing and have been loaded again.')
        elif self.killswitch_ok is not False:  # say it once, not every 2 seconds
            log.error('Could not load the kill switch: %s', err)
        self.killswitch_ok = loaded

    def run_checks(self):
        """Run the leak checks and refresh everything shown on the page. Caller holds op_lock."""
        self.next_check = time.monotonic() + self.interval
        self.refresh_vpns()
        with self.lock:
            active, ks_on = self.active, self.killswitch_on
        result = leak_checks(active is not None, self.settings.get('home_ip'), ks_on)
        interfaces, lan = list_interfaces()
        live = live_stats() if active else None
        # what leaked (a kill switch turned off on purpose is shown, but isn't a leak)
        fails = ', '.join(c['name'] for c in result['checks']
                          if c['level'] == 'fail' and (ks_on or c['id'] != 'killswitch'))
        with self.lock:
            self.result, self.interfaces, self.lan, self.live = result, interfaces, lan, live
            changed = self._add_to_history(result['at'], result['level'], fails)
        if changed:
            self._save_history()
        self.note_change(result, fails, active)

    def note_change(self, result, fails, active):
        level, before = result['level'], self.last_level
        if level == 'leak' and (before != 'leak' or fails != self.last_fails):
            self.event('fail', f'Leak detected: {fails}')
        elif before == 'leak' and level != 'leak':
            self.event('ok', 'Leak cleared')
        elif level == 'down' and before == 'ok':
            warn = next(c['text'] for c in result['checks'] if c['level'] == 'warn')
            self.event('warn', f'Connection lost: {warn}')
        elif level == 'ok' and before == 'down':
            self.event('ok', f'Connection to {self.vpn_name(active)} is back')
        self.last_level, self.last_fails = level, fails

    def auto_reconnect(self):
        """Bring a dead tunnel back: reconnect when it's down or the server stopped answering."""
        with self.lock:
            active, result = self.active, self.result
        if not active or not result:
            return
        tunnel = next(c for c in result['checks'] if c['id'] == 'tunnel')
        now = time.monotonic()
        if tunnel['level'] == 'ok' or now - self.connected_at < RECONNECT_GRACE \
                or now - self.last_reconnect < RECONNECT_EVERY:
            return
        self.last_reconnect = now
        log.warning('Tunnel is not working (%s); reconnecting', tunnel['text'])
        try:
            self.connect(active, why='auto')
        except ConfigError as e:
            log.warning('Reconnect failed: %s', e)

    # ── switching VPNs ──

    def tunnel_working(self):
        """Did the last check find the tunnel working?"""
        with self.lock:
            checks = self.result['checks'] if self.result else []
        return any(c['id'] == 'tunnel' and c['level'] == 'ok' for c in checks)

    def connect(self, vid, why='switch'):
        """Bring the tunnel up with VPN `vid`. Caller holds op_lock. Raises ConfigError.

        why: switch (picked on the page), reconnect (asked on the page), start (after a
        restart) or auto (monitor). A switch away from a working tunnel goes back to it if
        the new VPN doesn't answer. Otherwise `vid` becomes the VPN in use either way, and
        the monitor keeps trying it.
        """
        try:
            name, conf, _ = read_vpn(vid)
        except ConfigError as e:
            message = f'Could not connect to {self.vpn_name(vid)}: {e}'
            if why != 'auto':
                self.event('fail', message)
            raise ConfigError(message) from None
        with self.lock:
            back_to = self.active if why == 'switch' and self.active and self.tunnel_working() else None
            self.switching = vid
        old_text = read_text(ACTIVE_CONF) if back_to else None
        touched = False  # has the running tunnel been changed yet?
        try:
            try:
                ip = resolve_host(conf.host)
                if not ipv6_enabled():
                    conf = without_ipv6(conf)
                log.info('Connecting to %s (%s) at %s:%s', name, why, ip, conf.port)
                touched = True
                tunnel_up(render_wg(conf, ip, header=live_header(vid, name)))
                wait_tunnel()
            except Exception as e:  # whatever went wrong, don't leave the VM without a tunnel
                if not isinstance(e, ConfigError):
                    log.exception('Unexpected error while connecting to %s', name)
                    e = f'{short_error(e)}.'
                if back_to and not touched:
                    message = f'Could not connect to {name}: {e} Still connected to {self.vpn_name(back_to)}.'
                elif back_to and old_text:
                    back_name = 'the previous config' if back_to == vid else self.vpn_name(back_to)
                    try:
                        tunnel_up(old_text)
                        wait_tunnel()
                        message = f'Could not connect to {name}: {e} Went back to {back_name}.'
                    except Exception as e2:
                        log.error('Could not go back to %s: %s', back_name, e2)
                        message = (f'Could not connect to {name}: {e} Going back to {back_name} did not '
                                   'work either; Lab Tunnel Manager keeps trying it.')
                else:
                    if not touched and live_vpn_id() not in (None, vid):
                        tunnel_down()  # another VPN's tunnel must not keep running under this one's name
                    self.set_active(vid)
                    message = f'Could not connect to {name}: {e} Lab Tunnel Manager will keep trying.'
                if why == 'auto':
                    log.warning('%s', message)
                else:
                    self.event('fail', message)
                raise ConfigError(message) from None
            self.set_active(vid)
            self.connected_at = time.monotonic()
            self.event('ok', {'switch': f'Connected to {name}', 'reconnect': f'Reconnected to {name}',
                              'start': f'Connected to {name} after a restart',
                              'auto': f'{name} stopped working and was reconnected'}[why])
        finally:
            with self.lock:
                self.switching = None
            self.next_check = 0.0

    def disconnect(self):
        """Stop the tunnel and choose no VPN. Caller holds op_lock. The kill switch stays on."""
        with self.lock:
            vid = self.active
        tunnel_off()
        self.set_active(None)
        if vid:
            self.event('info', f'Disconnected from {self.vpn_name(vid)}. '
                               'The internet is blocked until you connect a VPN.')

    # ── API ──

    def status(self):
        with self.lock:
            return {
                'version': VERSION, 'now': time.time(),
                'host': {'name': socket.gethostname(), 'lan': self.lan},
                'interval': self.interval, 'intervals': INTERVALS, 'killswitch': self.killswitch_on,
                'active': self.active, 'switching': self.switching,
                'vpns': [self.vpn_view(v) for v in self.vpns],
                'result': self.result, 'historySlot': HISTORY_SLOT, 'historyLen': HISTORY_LEN,
                'history': sorted(self.history.values(), key=lambda h: h['slot']),
                'interfaces': self.interfaces, 'events': list(self.events)[::-1],
            }

    def vpn_view(self, v):
        """What the page may see of a VPN: never the private or preshared key."""
        if v['error']:
            return {'id': v['id'], 'name': v['name'], 'error': v['error'], 'file': str(vpn_file(v['id']))}
        c = v['conf']
        settings = [['Address', ', '.join(c.addresses)], ['DNS', ', '.join(c.dns)],
                    ['Server', f'{c.host}:{c.port}'], ['Server public key', c.peer_key],
                    ['Allowed IPs', ', '.join(c.allowed_ips)]]
        if c.preshared_key:
            settings.append(['Preshared key', 'set (not shown)'])
        if c.mtu:
            settings.append(['MTU', str(c.mtu)])
        if c.keepalive:
            settings.append(['Keepalive', f'{c.keepalive} s'])
        if v['meta'].get('Own public key'):
            settings.append(["This VM's public key", v['meta']['Own public key']])
        if v['meta'].get('Added'):
            settings.append(['Saved', v['meta']['Added']])
        return {'id': v['id'], 'name': v['name'], 'server': f'{c.host}:{c.port}', 'settings': settings,
                'live': self.live if v['id'] == self.active else None, 'file': str(vpn_file(v['id']))}

    def locked(self, fn, wait=30):  # a check run takes up to ~25 s when the tunnel is broken
        if not self.op_lock.acquire(timeout=wait):
            raise ConfigError('Another change is still running. Try again in a moment.')
        try:
            return fn()
        finally:
            self.op_lock.release()

    def api_status(self, body):
        return self.status()

    def api_check(self, body):
        self.locked(self.run_checks, wait=60)
        return self.status()

    def api_connect(self, body):
        vid = body.get('id')
        vpn_file(vid)

        def go():
            try:
                self.connect(vid, why='reconnect' if vid == self.active else 'switch')
            finally:
                self.run_checks()  # show the result either way
        self.locked(go)
        return self.status()

    def api_disconnect(self, body):
        def go():
            try:
                self.disconnect()
            finally:
                self.run_checks()
        self.locked(go)
        return self.status()

    def api_add(self, body):
        """Add a VPN, or change one (`replace` is its id). When changing, an empty config keeps
        the current one, so just the name changes."""
        replace = body.get('replace') or None
        if replace is not None:
            vpn_file(replace)
        result = {}

        def go():
            text, old_text = body.get('config'), None
            if replace:
                old_text = read_text(vpn_file(replace))
                if old_text is None:
                    raise ConfigError('That VPN no longer exists.')
                if not (isinstance(text, str) and text.strip()):
                    text = old_text
            in_use = replace is not None and replace == self.active
            was_working = self.tunnel_working()
            vid, notes = save_vpn(body.get('name'), text, replace)
            self.refresh_vpns()
            name = self.vpn_name(vid)
            self.event('ok', f'{"Changed" if replace else "Added"} VPN {name}')
            result.update(id=vid, notes=notes, connectError=None)
            if in_use and not same_config(old_text, text):
                # The VPN in use got a new config. If the old one worked, the new one only stays
                # if it works too; otherwise there's nothing to lose, and the new one is kept.
                try:
                    self.connect(vid, why='switch' if was_working else 'reconnect')
                except ConfigError as e:
                    if not was_working:
                        result['connectError'] = str(e)
                    else:
                        write_file(vpn_file(vid), old_text)
                        self.refresh_vpns()
                        self.event('info', f'Kept the previous config of {self.vpn_name(vid)}')
                        raise ConfigError(f'{e} The saved config was not changed.') from None
                finally:
                    self.run_checks()
            elif body.get('connect') and not in_use:
                try:
                    self.connect(vid, why='switch')
                except ConfigError as e:
                    result['connectError'] = str(e)
                finally:
                    self.run_checks()
        self.locked(go)
        return {**result, 'status': self.status()}

    def api_remove(self, body):
        """Remove a VPN. Removing the one in use disconnects it first."""
        vid = body.get('id')
        path = vpn_file(vid)

        def go():
            if not path.exists():
                raise ConfigError('That VPN no longer exists.')
            name, in_use = self.vpn_name(vid), vid == self.active
            if in_use:
                self.disconnect()
            path.unlink()
            self.refresh_vpns()
            self.event('info', f'Removed VPN {name}')
            if in_use:
                self.run_checks()
        self.locked(go)
        return self.status()

    def api_killswitch(self, body):
        """Turn the kill switch on or off. Off: nothing outgoing is blocked any more."""
        on = body.get('on')
        if not isinstance(on, bool):
            raise ConfigError('Expected "on": true or false.')
        with self.ks_lock:  # the 2-second repair loop waits, so it never sees a half-made change
            changed = on != self.killswitch_on
            with self.lock:
                self.killswitch_on = on
            self.save_state()
            if on:
                self._heal_on(toggled=True)
            else:
                self._heal_off()
        if changed:
            self.event('ok' if on else 'fail', 'Kill switch turned on.' if on else
                       'Kill switch turned OFF on the page: if the VPN drops, traffic leaves without it.')
        if not self.killswitch_ok:
            raise ConfigError('Could not change the firewall rules. Details: journalctl -u lab-tunnel-manager')
        if self.op_lock.acquire(timeout=30):  # show the new state; if a change is running, the next check will
            try:
                self.run_checks()
            finally:
                self.op_lock.release()
        return self.status()

    def api_settings(self, body):
        interval = body.get('interval')
        if interval not in INTERVALS:
            raise ConfigError('Unknown interval.')
        with self.lock:
            self.interval = interval
            self.next_check = min(self.next_check, time.monotonic() + interval)  # sooner, never later
        self.save_state()
        self.wake.set()
        return self.status()

    # ── access ──

    def client_allowed(self, host):
        try:
            ip = ipaddress.ip_address(host.split('%')[0])
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return ip.is_loopback or any(ip in net for net in self.allowed)

    def check_password(self, password, client):
        with self.login_lock:
            if password_matches(password, self.settings['password']):
                log.info('Login from %s', client)
                return True
            log.warning('Wrong password from %s', client)
            time.sleep(1)
            return False

    def _sign(self, expires):
        return hmac.new(self.secret, str(expires).encode(), 'sha256').hexdigest()

    def new_session(self):
        expires = int(time.time()) + SESSION_DAYS * 86400
        return f'{expires}.{self._sign(expires)}'

    def session_ok(self, token):
        expires, _, sig = (token or '').partition('.')
        return (re.fullmatch(r'[0-9]{1,12}', expires) is not None and int(expires) > time.time()
                and hmac.compare_digest(sig.encode(), self._sign(int(expires)).encode()))


def tunnel_down():
    run(['systemctl', '--no-ask-password', 'stop', WG_UNIT], timeout=60)
    run(['systemctl', '--no-ask-password', 'reset-failed', WG_UNIT], timeout=10)
    if link_exists(IFACE):  # left over from a manual wg-quick up, or a stop that failed
        run(['wg-quick', 'down', IFACE], timeout=30)
        if link_exists(IFACE):
            run(['ip', 'link', 'delete', 'dev', IFACE], timeout=10)


def ipv6_enabled():
    """False when IPv6 is turned off on this VM (then wg-quick can't set IPv6 addresses)."""
    return (read_text(Path('/proc/sys/net/ipv6/conf/default/disable_ipv6')) or '1').strip() == '0'


def without_ipv6(c):
    """The config minus its IPv6 parts, for a VM with IPv6 turned off."""
    v4 = [a for a in c.addresses if ':' not in a]
    if not v4:
        raise ConfigError('The config only has an IPv6 Address, and IPv6 is turned off on this VM.')
    return dataclasses.replace(c, addresses=v4, allowed_ips=[a for a in c.allowed_ips if ':' not in a],
                               dns=[d for d in c.dns if ':' not in d] or ['1.1.1.1'])


def tunnel_off():
    """Stop the tunnel and keep it off, also after a reboot."""
    run(['systemctl', '--no-ask-password', 'disable', '--quiet', WG_UNIT], timeout=30)
    tunnel_down()
    ACTIVE_CONF.unlink(missing_ok=True)


def live_header(vid, name):
    return f'# Managed by Lab Tunnel Manager: edits here are overwritten.\n# VPN: {vid} ({name})'


def live_vpn_id():
    """Which saved VPN the running tunnel config was made from (None if unknown)."""
    m = re.search(r'^# VPN: ([a-z0-9-]+)', read_text(ACTIVE_CONF) or '', re.M)
    return m.group(1) if m else None


def tunnel_up(text):
    """(Re)start the tunnel with this wg-quick config. Raises ConfigError with the reason."""
    tunnel_down()
    write_file(ACTIVE_CONF, text)
    run(['systemctl', '--no-ask-password', 'enable', '--quiet', WG_UNIT], timeout=30)  # so it comes back at boot
    started = int(time.time()) - 1
    code, _, err = run(['systemctl', '--no-ask-password', 'start', WG_UNIT], timeout=60)
    if code != 0:
        reason = unit_error(started) or (err.splitlines() or ['unknown error'])[0]
        raise ConfigError(f'WireGuard did not start ({reason}).')


def unit_error(since):
    """The useful line of a failed wg-quick start, from the journal."""
    _, out, _ = run(['journalctl', '-u', WG_UNIT, f'--since=@{since}', '-o', 'cat', '--no-pager'], timeout=10)
    skip = ('[#]', 'Starting', 'Started', 'Stopping', 'Stopped', 'Failed to start', 'wg-quick@', 'Finished')
    lines = [line.strip() for line in out.splitlines() if line.strip() and not line.strip().startswith(skip)]
    return lines[-1] if lines else ''


def wait_tunnel(seconds=CONNECT_WAIT):
    """Wait until the new tunnel carries traffic: the server answers (handshake) and a request
    for the public IP goes through it. A handshake alone isn't enough: a server with a wrong
    Address or no NAT answers handshakes but passes nothing."""
    deadline = time.monotonic() + seconds
    err = 'no answer'
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            if route_dev(public_ip(budget=left)['to']) == IFACE:
                return
            err = 'traffic is not routed into the tunnel'
        except Exception as e:  # the tunnel isn't ready yet, or isn't working
            err = short_error(e)
        time.sleep(0.5)
    if handshake_age() is None:
        raise ConfigError(f'The VPN server did not answer within {seconds} seconds. '
                          'Check that the keys are right and the server is reachable.')
    raise ConfigError(f'The VPN server answered, but no internet traffic gets through it ({err}). '
                      'Check the Address in the config, and the server\'s forwarding and NAT.')


# ───────────────────────────── HTTP ─────────────────────────────

STATIC = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/index.html': ('index.html', 'text/html; charset=utf-8'),
    '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
    '/style.css': ('style.css', 'text/css; charset=utf-8'),
}
ROUTES = {
    ('GET', '/api/status'): App.api_status,
    ('POST', '/api/check'): App.api_check,
    ('POST', '/api/connect'): App.api_connect,
    ('POST', '/api/disconnect'): App.api_disconnect,
    ('POST', '/api/vpn/add'): App.api_add,
    ('POST', '/api/vpn/remove'): App.api_remove,
    ('POST', '/api/settings'): App.api_settings,
    ('POST', '/api/killswitch'): App.api_killswitch,
}
HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'self'",
}


class Handler(BaseHTTPRequestHandler):
    app: App = None
    server_version = 'lab-tunnel-manager'
    sys_version = ''
    timeout = 30  # seconds a slow client may hold a connection

    def log_message(self, fmt, *args):
        log.debug('%s %s', self.client_address[0], fmt % args)

    def do_GET(self):
        self.handle_request('GET')

    def do_HEAD(self):
        self.handle_request('GET')

    def do_POST(self):
        self.handle_request('POST')

    def handle_request(self, method):
        client = self.client_address[0]
        try:
            if not self.app.client_allowed(client):
                log.warning('Refused %s %s from %s: not in the allowed ranges', method, self.path, client)
                return self.reply(403, {'error': 'Not allowed from this address'})
            path = urlsplit(self.path).path
            if method == 'GET' and path in STATIC:
                return self.static(*STATIC[path])
            if method == 'GET' and path == '/healthz':
                return self.reply(200, {'ok': True, 'version': VERSION})
            if method == 'POST' and path == '/api/login':
                return self.login()
            if not self.app.session_ok(self.cookie()):
                return self.reply(401, {'error': 'Log in first'})
            if method == 'POST' and path == '/api/logout':
                return self.reply(200, {'ok': True}, cookie=f'{COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict')
            route = ROUTES.get((method, path))
            if route is None:
                return self.reply(404, {'error': 'Not found'})
            body = self.read_body() if method == 'POST' else {}
            self.reply(200, route(self.app, body))
        except ConfigError as e:
            self.reply(400, {'error': str(e)})
        except Exception:
            log.exception('%s %s failed', method, self.path)
            self.reply(500, {'error': 'Something went wrong. Details are in: journalctl -u lab-tunnel-manager'})

    def read_body(self):
        if self.headers.get_content_type() != 'application/json':
            raise ConfigError('Expected a JSON request.')
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= 256_000:
            raise ConfigError('Request too large.')
        try:
            data = json.loads(self.rfile.read(length) or b'{}')
        except ValueError:
            raise ConfigError('Bad JSON in the request.') from None
        if not isinstance(data, dict):
            raise ConfigError('Bad JSON in the request.')
        return data

    def cookie(self):
        # By hand: other apps on this VM's address may set cookies that the standard library's
        # parser rejects, and then it would drop ours too (browsers share cookies across ports).
        for header in self.headers.get_all('Cookie') or []:
            for part in header.split(';'):
                name, eq, value = part.strip().partition('=')
                if eq and name == COOKIE:
                    return value.strip().strip('"')
        return ''

    def login(self):
        password = self.read_body().get('password')
        if not isinstance(password, str) or not password or len(password) > 1000:
            raise ConfigError('Enter the password.')
        if not self.app.check_password(password, self.client_address[0]):
            return self.reply(401, {'error': 'Wrong password'})
        cookie = (f'{COOKIE}={self.app.new_session()}; Max-Age={SESSION_DAYS * 86400}; '
                  'Path=/; HttpOnly; SameSite=Strict')
        self.reply(200, {'ok': True}, cookie=cookie)

    def static(self, name, ctype):
        try:
            body = (WEB_DIR / name).read_bytes()
        except OSError:
            return self.reply(404, {'error': 'Not found'})
        self.send(200, body, ctype, {'Cache-Control': 'no-cache'})

    def reply(self, code, data, cookie=None):
        extra = {'Cache-Control': 'no-store'}
        if cookie:
            extra['Set-Cookie'] = cookie
        self.send(code, json.dumps(data).encode(), 'application/json', extra)

    def send(self, code, body, ctype, extra):
        try:
            self.send_response(code)
            for k, v in {'Content-Type': ctype, 'Content-Length': str(len(body)), **HEADERS, **extra}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass  # the browser went away


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32
    address_family = socket.AF_INET6

    def server_bind(self):
        # Not HTTPServer.server_bind: it does a DNS lookup, which can hang with no VPN up.
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = 'lab-tunnel-manager', self.server_address[1]

    def handle_error(self, request, client_address):
        log.debug('Connection from %s failed', client_address[0], exc_info=True)


class Server4(Server):
    address_family = socket.AF_INET


def make_server(port):
    """Listen on every address, IPv4 and IPv6; IPv4 only if IPv6 is turned off."""
    try:
        return Server(('::', port), Handler)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            raise SystemExit(f'Port {port} is already in use. Pick another one with: sudo lab-tunnel-manager setup')
        log.warning('IPv6 is not available (%s); listening on IPv4 only', e)
    try:
        return Server4(('0.0.0.0', port), Handler)
    except OSError as e:
        raise SystemExit(f'Could not listen on port {port}: {e}')


# ───────────────────────────── commands ─────────────────────────────

def cmd_serve(args):
    settings = load_settings()
    if os.geteuid() != 0:
        log.warning('Not running as root: switching VPNs and the kill switch will not work.')
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    app = App(settings)
    Handler.app = app
    server = make_server(int(settings['port']))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    app.start()
    log.info('Listening on port %s', settings['port'])
    sd_notify('READY=1')
    try:
        server.serve_forever(poll_interval=1)
    finally:
        log.info('Stopped. The VPN and the kill switch stay as they are.')


def require_root():
    if os.geteuid() != 0:
        raise SystemExit('Run this as root (sudo).')


def ask(prompt, default, parse):
    while True:
        try:
            answer = input(f'{prompt} [{default}]: ').strip() or default
        except EOFError:
            return parse(default)
        try:
            return parse(answer)
        except ValueError as e:
            print(f'  {e}')


def ask_new_password():
    while True:
        password = getpass.getpass('New password for the web page (at least 8 characters): ')
        if len(password) < 8:
            print('  Too short.')
        elif getpass.getpass('Same password again: ') != password:
            print("  They don't match.")
        else:
            return password


def cmd_setup(args):
    require_root()
    ETC_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    VPN_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = read_json(SETTINGS_FILE, {})
    s = s if isinstance(s, dict) else {}
    print('Press Enter to keep the value in [brackets].\n')

    current_port = s.get('port')

    def parse_port(text):
        if not text.isdigit() or not 1 <= int(text) <= 65535:
            raise ValueError('Enter a port number from 1 to 65535.')
        port = int(text)
        if port != current_port:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind(('0.0.0.0', port))
                except OSError:
                    raise ValueError(f'Port {port} is already used by another program.') from None
        return port

    port = ask('Port for the web page', str(current_port or 8080), parse_port)
    print('\nWhich addresses may open the web page? One or more ranges, separated by spaces or commas.')
    print('  Examples: 192.168.50.0/24   10.0.0.5   0.0.0.0/0 (any IPv4)   ::/0 (any IPv6)   all')
    you = ssh_client_ip()
    default = s.get('allowed') or [lan_subnet() or '192.168.0.0/16']
    if not s.get('allowed') and you and not in_ranges(you, default):
        default.append(you)  # the computer this is being set up from
    allowed = ask('Allowed ranges', ' '.join(default), parse_ranges)
    print(f'  Allowed: {", ".join(allowed)}')
    if you and not in_ranges(you, allowed):
        print(f'  Note: you are connected from {you}, which is not in these ranges, '
              'so the page will not open from there.')

    keep = False
    if s.get('password'):
        keep = ask('\nKeep the current password? (y/n)', 'y', lambda a: a.lower().startswith('y'))
    else:
        print()
    if keep:
        password, secret = s['password'], s.get('secret') or secrets.token_hex(32)
    else:
        password, secret = hash_password(ask_new_password()), secrets.token_hex(32)

    print('\nLooking up your home IP, to recognise it if it ever leaks...')
    try:
        home_ip = public_ip(mark=FWMARK)['ip']
        print(f'  {home_ip}')
    except Exception as e:
        home_ip = s.get('home_ip')
        print(f'  Could not find it out ({short_error(e)}). '
              + (f'Keeping {home_ip}.' if home_ip else 'The home IP comparison will be skipped.'))

    rules = checked_rules(port, allowed)
    s.update(port=port, allowed=allowed, password=password, secret=secret, home_ip=home_ip)
    write_file(SETTINGS_FILE, json.dumps(s, indent=2) + '\n')
    print(f'\nSaved {SETTINGS_FILE} and {KILLSWITCH_FILE}')
    if args.no_apply:  # install.sh applies them itself
        write_file(KILLSWITCH_FILE, rules)
        return 0
    loaded, err = apply_killswitch(rules, port, allowed)
    print('Kill switch rules loaded.' if loaded else f'Could not load the kill switch rules: {err}')
    restart_service()
    return 0 if loaded else 1


def checked_rules(port, allowed):
    """The kill switch rules for these settings, after nft has checked them (without loading)."""
    try:
        rules, off = killswitch_rules(port, allowed), killswitch_rules(port, allowed, enabled=False)
    except (TypeError, ValueError) as e:
        raise SystemExit(f'The settings have a bad port or allowed range ({e}). Fix them with: sudo lab-tunnel-manager setup')
    code, _, err = run(['nft', '-c', '-f', '/dev/stdin'], stdin=rules + off, timeout=15)  # both variants
    if code != 0:
        raise SystemExit(f'The kill switch rules were rejected by nft: {err}')
    return rules


def apply_killswitch(rules, port, allowed):
    """Write the kill switch file and load the rules that match the choice on the page. The file
    always holds the "on" rules: that's what loads at boot, before the service decides."""
    write_file(KILLSWITCH_FILE, rules)
    if read_state().get('killswitch') is False:
        code, _, err = run(['nft', '-f', '/dev/stdin'], stdin=killswitch_rules(port, allowed, enabled=False), timeout=15)
        return code == 0, err
    return load_killswitch()


def cmd_rules(args):
    """Rebuild the kill switch rules from the saved settings and load them (used by upgrade.sh)."""
    require_root()
    s = load_settings()
    rules = checked_rules(int(s['port']), s['allowed'])
    if args.check:
        print('Kill switch rules OK.')
        return 0
    loaded, err = apply_killswitch(rules, int(s['port']), s['allowed'])
    print('Kill switch rules written and loaded.' if loaded else f'Could not load the kill switch rules: {err}')
    return 0 if loaded else 1


def restart_service():
    if run(['systemctl', 'is-active', '--quiet', SERVICE])[0] == 0:
        code, _, err = run(['systemctl', '--no-ask-password', 'restart', SERVICE], timeout=60)
        print('Service restarted.' if code == 0 else f'Restart the service yourself: {err}')


def in_ranges(ip, ranges):
    ip = ipaddress.ip_address(ip)
    return any(ip in ipaddress.ip_network(n, strict=False) for n in ranges)


def ssh_client_ip():
    """The address of the computer this terminal's SSH session comes from, or None.
    sudo hides SSH_CLIENT, so look for it in the environment of the parent processes."""
    pid = os.getpid()
    for _ in range(30):
        try:
            for item in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0'):
                if item.startswith((b'SSH_CLIENT=', b'SSH_CONNECTION=')):
                    ip = item.split(b'=', 1)[1].split(b' ')[0].decode('ascii', 'replace')
                    if is_ip(ip):
                        return str(ipaddress.ip_address(ip).ipv4_mapped or ip) if ':' in ip else ip
            pid = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            return None
        if pid <= 1:
            return None
    return None


def cmd_password(args):
    require_root()
    s = load_settings()
    s['password'] = hash_password(ask_new_password())
    s['secret'] = secrets.token_hex(32)  # logs out every browser
    write_file(SETTINGS_FILE, json.dumps(s, indent=2) + '\n')
    print('Password changed. Every browser has to log in again.')
    restart_service()
    return 0


def cmd_check(args):
    require_root()  # reading the firewall rules needs root
    s = read_json(SETTINGS_FILE, {})
    s = s if isinstance(s, dict) else {}
    state = read_state()
    result = leak_checks(bool(state.get('active')), s.get('home_ip'), state.get('killswitch') is not False)
    marks = {'ok': 'ok  ', 'warn': 'WARN', 'fail': 'FAIL'}
    for c in result['checks']:
        print(f'{marks[c["level"]]}  {c["name"]:<12} {c["text"]}')
    print(f'\nOverall: {result["level"]}')
    return 0 if result['level'] in ('ok', 'none') else 1


class JournalFormatter(logging.Formatter):
    """Under systemd, prefix lines with their syslog priority so `journalctl -p err` works."""
    PRIORITY = {logging.DEBUG: 7, logging.INFO: 6, logging.WARNING: 4, logging.ERROR: 3, logging.CRITICAL: 2}

    def format(self, record):
        return f'<{self.PRIORITY.get(record.levelno, 6)}>{super().format(record)}'


def setup_logging(verbose):
    handler = logging.StreamHandler(sys.stdout)
    if os.environ.get('JOURNAL_STREAM'):
        handler.setFormatter(JournalFormatter('%(message)s'))
    else:
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    log.addHandler(handler)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog='lab-tunnel-manager', description=__doc__.split('\n\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('serve', help='run the web service (systemd starts this)').add_argument(
        '--verbose', action='store_true', help='also log every web request')
    sub.add_parser('setup', help='change port, allowed ranges and password, and apply them').add_argument(
        '--no-apply', action='store_true', help="only save; don't reload the kill switch or restart (install.sh)")
    sub.add_parser('password', help='change the web page password')
    sub.add_parser('check', help='run the leak checks once and print them')
    sub.add_parser('rules', help='rebuild the kill switch rules from the settings and load them').add_argument(
        '--check', action='store_true', help='only check them, change nothing')
    sub.add_parser('version', help='print the version')
    args = parser.parse_args(argv)
    setup_logging(getattr(args, 'verbose', False))
    commands = {'serve': cmd_serve, 'setup': cmd_setup, 'password': cmd_password, 'check': cmd_check, 'rules': cmd_rules,
                'version': lambda _: print(f'Lab Tunnel Manager {VERSION}')}
    try:
        return commands[args.command](args) or 0
    except (KeyboardInterrupt, EOFError):
        print('\nCancelled.')
        return 1


if __name__ == '__main__':
    sys.exit(main())
