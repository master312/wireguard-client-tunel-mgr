"""Unit tests for lab_tunnel_manager.py. Run from the project folder: python3 -m unittest -v"""
import base64
import contextlib
import http.client
import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TMP = tempfile.mkdtemp(prefix='ltm-test-')
os.environ.update(LAB_TUNNEL_MANAGER_ETC=f'{TMP}/etc', LAB_TUNNEL_MANAGER_STATE=f'{TMP}/state',
                  LAB_TUNNEL_MANAGER_WG_DIR=f'{TMP}/wg')
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import lab_tunnel_manager as ltm  # noqa: E402

ltm.log.disabled = True  # the flows below log on purpose; keep the test output readable


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)  # leave nothing behind in /tmp

KEY1 = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(1, 33))).decode()
KEY3 = base64.b64encode(bytes(range(2, 34))).decode()
REFUSED = ConnectionRefusedError(111, 'Connection refused')  # what a VPN that blocks a service answers

PROVIDER_CONF = f"""\ufeff# Provider config, Windows line endings\r
[Interface]\r
PrivateKey = {KEY1}\r
Address = 10.64.12.5/32,fc00:bbbb::5/128\r
DNS = 10.64.0.1\r
PostUp = iptables -I OUTPUT ! -o %i -j REJECT  # their own kill switch\r
PreDown = iptables -D OUTPUT ! -o %i -j REJECT\r
\r
[Peer]\r
PublicKey = {KEY2}\r
PresharedKey = {KEY3}\r
AllowedIPs = 0.0.0.0/0,::/0\r
Endpoint = nl-ams-012.provider.example:51820\r
"""


def conf(**changes):
    """A minimal valid config with some lines changed or removed (value None)."""
    lines = {'PrivateKey': KEY1, 'Address': '10.66.0.2/32', 'DNS': '10.66.0.1',
             'PublicKey': KEY2, 'AllowedIPs': '0.0.0.0/0, ::/0', 'Endpoint': '203.0.113.24:51820'}
    lines.update(changes)
    iface = [f'{k} = {v}' for k, v in lines.items() if k in ('PrivateKey', 'Address', 'DNS', 'MTU') and v]
    peer = [f'{k} = {v}' for k, v in lines.items()
            if k in ('PublicKey', 'AllowedIPs', 'Endpoint', 'PersistentKeepalive') and v]
    return '[Interface]\n' + '\n'.join(iface) + '\n\n[Peer]\n' + '\n'.join(peer) + '\n'


class ParseConfig(unittest.TestCase):
    def test_provider_config(self):
        c, notes = ltm.parse_wg(PROVIDER_CONF)
        self.assertEqual(c.host, 'nl-ams-012.provider.example')
        self.assertEqual(c.port, 51820)
        self.assertEqual(c.addresses, ['10.64.12.5/32', 'fc00:bbbb::5/128'])
        self.assertEqual(c.preshared_key, KEY3)
        self.assertEqual(c.dns, ['10.64.0.1'])
        self.assertTrue(any('PostUp' in n for n in notes))

    def test_minimal(self):
        c, notes = ltm.parse_wg(conf())
        self.assertEqual(notes, [])
        self.assertEqual(c.allowed_ips, ['0.0.0.0/0', '::/0'])

    def test_case_and_spacing(self):
        text = conf().replace('PrivateKey = ', 'privatekey=').replace('[Peer]', '[ peer ]')
        self.assertEqual(ltm.parse_wg(text)[0].private_key, KEY1)

    def test_repeated_lists_accumulate(self):
        text = conf(AllowedIPs='0.0.0.0/0').replace('Endpoint', 'AllowedIPs = ::/0\nEndpoint')
        self.assertEqual(ltm.parse_wg(text)[0].allowed_ips, ['0.0.0.0/0', '::/0'])

    def test_no_dns_adds_cloudflare(self):
        c, notes = ltm.parse_wg(conf(DNS=None))
        self.assertEqual(c.dns[:1], ['1.1.1.1'])
        self.assertTrue(any('DNS' in n for n in notes))

    def test_search_domain_only_dns_adds_server(self):
        c, _ = ltm.parse_wg(conf(DNS='corp.example'))
        self.assertEqual(c.dns, ['1.1.1.1', '1.0.0.1', 'corp.example'])

    def test_no_ipv6_route_is_a_note(self):
        _, notes = ltm.parse_wg(conf(AllowedIPs='0.0.0.0/0'))
        self.assertTrue(any('IPv6' in n for n in notes))

    def test_ipv6_endpoint(self):
        c, _ = ltm.parse_wg(conf(Endpoint='[2001:db8::1]:51820'))
        self.assertEqual((c.host, c.port), ('2001:db8::1', 51820))
        self.assertIn('Endpoint = [2001:db8::9]:51820', ltm.render_wg(c, endpoint_ip='2001:db8::9'))

    def test_split_default_route_is_normalised(self):
        c, notes = ltm.parse_wg(conf(AllowedIPs='0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1'))
        self.assertEqual(c.allowed_ips, ['0.0.0.0/0', '::/0'])
        self.assertEqual(len(notes), 2)
        c, _ = ltm.parse_wg(conf(AllowedIPs='::0/0, 0.0.0.0/0, 0.0.0.0/0'))  # Mullvad writes ::0/0
        self.assertEqual(c.allowed_ips, ['0.0.0.0/0', '::/0'])

    def test_empty_values_and_space_separated_lists(self):
        text = conf(Address='10.66.0.2/32 fd00::2/128', DNS='10.66.0.1 10.66.0.2').replace(
            '[Peer]', 'PostUp =\nMTU =\n[Peer]')
        c, notes = ltm.parse_wg(text)
        self.assertEqual((c.addresses, c.dns, c.mtu, notes), (['10.66.0.2/32', 'fd00::2/128'],
                                                              ['10.66.0.1', '10.66.0.2'], None, []))
        self.assertIn('1.1.1.1', ltm.parse_wg(conf(DNS=None).replace('[Peer]', 'DNS =\n[Peer]'))[0].dns)
        with self.assertRaisesRegex(ltm.ConfigError, 'not a valid range'):
            ltm.parse_wg(conf(AllowedIPs='0.0.0.0/0 ::/0'))  # wg needs commas here

    def test_without_ipv6(self):
        c, _ = ltm.parse_wg(PROVIDER_CONF)
        v4 = ltm.without_ipv6(c)
        self.assertEqual((v4.addresses, v4.allowed_ips), (['10.64.12.5/32'], ['0.0.0.0/0']))
        with self.assertRaisesRegex(ltm.ConfigError, 'only has an IPv6'):
            ltm.without_ipv6(ltm.parse_wg(conf(Address='fd00::2/128'))[0])

    def test_android_app_settings_removed(self):
        text = conf().replace('[Peer]', 'ExcludedApplications = com.example.app\n[Peer]')
        _, notes = ltm.parse_wg(text)
        self.assertTrue(any('Android' in n for n in notes))

    def test_same_config(self):
        self.assertTrue(ltm.same_config(conf(), '# a comment\n' + conf().replace(' = ', '=')))
        self.assertFalse(ltm.same_config(conf(), conf(Endpoint='203.0.113.25:51820')))
        self.assertFalse(ltm.same_config(None, conf()))

    def test_keepalive_and_mtu(self):
        c, _ = ltm.parse_wg(conf(PersistentKeepalive='25', MTU='1420'))
        self.assertEqual((c.keepalive, c.mtu), (25, 1420))
        self.assertIsNone(ltm.parse_wg(conf(PersistentKeepalive='off'))[0].keepalive)
        self.assertIsNone(ltm.parse_wg(conf(PersistentKeepalive='0'))[0].keepalive)

    def test_errors(self):
        cases = {
            'must include 0.0.0.0/0': conf(AllowedIPs='10.0.0.0/8'),
            'AllowedIPs must include': conf(AllowedIPs='0.0.0.0/1, ::/0'),
            'no [Peer]': conf().split('[Peer]')[0],
            'more than one [Peer]': conf() + conf().split('\n\n')[1],
            'exactly one [Interface]': conf() + '[Interface]\n',
            'PrivateKey is not a valid': conf(PrivateKey='abc'),
            'PublicKey in [Peer] is missing': conf(PublicKey=None),
            'Endpoint "vpn.example.com"': conf(Endpoint='vpn.example.com'),
            'Endpoint "1.2.3.4:99999"': conf(Endpoint='1.2.3.4:99999'),
            'Address "10.0.0.300/32"': conf(Address='10.0.0.300/32'),
            'unknown setting "Foo"': conf().replace('[Peer]', 'Foo = bar\n[Peer]'),
            'is set twice': conf().replace('[Peer]', f'PrivateKey = {KEY1}\n[Peer]'),
            'must come after': 'PrivateKey = x\n' + conf(),
            'is not [Interface] or [Peer]': conf().replace('[Peer]', '[Wat]'),
            'expected "Name = value"': conf().replace('[Peer]', 'just some words\n[Peer]'),
            'too long': 'x' * 40_000,
            'Address "fe80::1%$(reboot…"': conf(Address='fe80::1%$(reboot)/64'),   # Python accepts any scope id
            'DNS entry "fe80::1%eth0"': conf(DNS='fe80::1%eth0'),
            'MTU must be a number': conf(MTU='²'),                                 # a digit that int() can't read
        }
        for expected, text in cases.items():
            with self.subTest(expected):
                with self.assertRaises(ltm.ConfigError) as ctx:
                    ltm.parse_wg(text)
                self.assertIn(expected, str(ctx.exception))

    def test_errors_never_show_a_whole_key(self):
        for text in (conf().replace(f'PrivateKey = {KEY1}', f'PrivateKey: {KEY1}'),   # "unknown setting"
                     conf().replace(f'PrivateKey = {KEY1}', KEY1),                    # the key alone on a line
                     conf().replace(f'PrivateKey = {KEY1}', f'PrivateKey {KEY1[:-1]}'),  # no "=" at all
                     conf().replace('[Peer]', f'[{KEY1}')):
            with self.subTest(text), self.assertRaises(ltm.ConfigError) as ctx:
                ltm.parse_wg(text)
            self.assertNotIn(KEY1[:20], str(ctx.exception))

    def test_render_round_trip(self):
        c, _ = ltm.parse_wg(PROVIDER_CONF)
        stored = ltm.render_wg(c, header='# Name: Paid')
        self.assertEqual(ltm.parse_wg(stored)[0], c)
        self.assertNotIn('FwMark', stored)
        self.assertNotIn('PostUp', stored)
        live = ltm.render_wg(c, endpoint_ip='198.51.100.7')
        self.assertIn(f'FwMark = {ltm.FWMARK}', live)
        self.assertIn('Endpoint = 198.51.100.7:51820', live)
        self.assertEqual(ltm.parse_wg(live)[1], [ltm.REMOVED_NOTES['routing']])


class Store(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(ltm.VPN_DIR, ignore_errors=True)

    def test_save_list_replace(self):
        vid, notes = ltm.save_vpn('  Paid   VPN ', PROVIDER_CONF)
        self.assertEqual(vid, 'paid-vpn')
        self.assertEqual(os.stat(ltm.vpn_file(vid)).st_mode & 0o777, 0o600)
        [v] = ltm.list_vpns()
        self.assertEqual((v['name'], v['error']), ('Paid VPN', None))
        with self.assertRaises(ltm.ConfigError):
            ltm.save_vpn('paid vpn', conf())  # same name, any case
        self.assertEqual(ltm.save_vpn('Paid VPN', conf(), replace=vid)[0], vid)
        self.assertEqual(ltm.read_vpn(vid)[1].host, '203.0.113.24')
        self.assertEqual(ltm.save_vpn('!!!', conf())[0], 'vpn')

    def test_broken_file_is_listed_not_fatal(self):
        ltm.VPN_DIR.mkdir(parents=True, exist_ok=True)
        (ltm.VPN_DIR / 'broken.conf').write_text('# Name: Broken\n[Interface]\n')
        (ltm.VPN_DIR / 'Bad Name.conf').write_text(conf())
        [v] = ltm.list_vpns()
        self.assertEqual(v['name'], 'Broken')
        self.assertTrue(v['error'])

    def test_ids_cannot_escape(self):
        for bad in ('../settings', 'a/b', '', None, 'A', '-x', 'x' * 40):
            with self.subTest(bad), self.assertRaises(ltm.ConfigError):
                ltm.vpn_file(bad)


class Ranges(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ltm.parse_ranges('192.168.50.10/24, 10.0.0.5'), ['10.0.0.5/32', '192.168.50.0/24'])
        self.assertEqual(ltm.parse_ranges('0.0.0.0'), ['0.0.0.0/0'])
        self.assertEqual(ltm.parse_ranges('all'), ['0.0.0.0/0', '::/0'])
        self.assertEqual(ltm.parse_ranges('192.168.0.0/16 192.168.50.0/24'), ['192.168.0.0/16'])
        self.assertEqual(ltm.parse_ranges('fd00::/8 ::1'), ['::1/128', 'fd00::/8'])
        for bad in ('', 'nope', '192.168.1.0/33'):
            with self.subTest(bad), self.assertRaises(ValueError):
                ltm.parse_ranges(bad)


class Access(unittest.TestCase):
    def setUp(self):
        self.app = ltm.App({'port': 8080, 'allowed': ['192.168.50.0/24', 'fd00::/8'],
                           'password': ltm.hash_password('correct horse'), 'secret': '00' * 32})

    def test_client_allowed(self):
        allow = self.app.client_allowed
        self.assertTrue(allow('192.168.50.7'))
        self.assertTrue(allow('::ffff:192.168.50.7'))
        self.assertTrue(allow('fd00::1'))
        self.assertTrue(allow('127.0.0.1') and allow('::1'))
        self.assertFalse(allow('192.168.51.7'))
        self.assertFalse(allow('::ffff:8.8.8.8'))
        self.assertFalse(allow('garbage'))

    def test_session_cookie_survives_other_cookies(self):
        h = ltm.Handler.__new__(ltm.Handler)
        for header in ('ltm_session=1.ab', 'flag; ltm_session=1.ab', 'x={"a":1}; ltm_session="1.ab"; y=2'):
            with self.subTest(header):
                h.headers = http.client.HTTPMessage()
                h.headers['Cookie'] = header
                self.assertEqual(h.cookie(), '1.ab')
        h.headers = http.client.HTTPMessage()
        self.assertEqual(h.cookie(), '')

    def test_password_and_sessions(self):
        self.assertTrue(self.app.check_password('correct horse', 'test'))
        token = self.app.new_session()
        self.assertTrue(self.app.session_ok(token))
        expires, _, sig = token.partition('.')
        self.assertFalse(self.app.session_ok(f'{int(expires) + 1}.{sig}'))   # tampered expiry
        self.assertFalse(self.app.session_ok(f'{expires}.{"0" * len(sig)}'))
        self.assertFalse(self.app.session_ok('1.abc'))                       # expired
        self.assertFalse(self.app.session_ok('') or self.app.session_ok('ü.ü'))
        for odd in ('².x', '9' * 5000 + '.x', '١٢٣.x', '-1.x'):  # digits that int() can't or shouldn't read
            self.assertFalse(self.app.session_ok(odd))


class KillSwitch(unittest.TestCase):
    def test_rules_mention_everything(self):
        rules = ltm.killswitch_rules(8080, ['192.168.50.0/24', '::/0'])
        self.assertIn('policy drop', rules)
        self.assertIn(f'meta mark {ltm.FWMARK} accept', rules)
        self.assertIn('ip saddr { 192.168.50.0/24 } tcp dport 8080 accept', rules)
        self.assertIn('meta nfproto ipv6 tcp dport 8080 accept', rules)
        self.assertEqual(rules.count(f'iifname "{ltm.IFACE}" ct state new drop'), 2)  # VM and containers
        off = ltm.killswitch_rules(8080, ['192.168.50.0/24'], enabled=False)
        self.assertNotIn('hook output', off)
        self.assertEqual(off.count(f'iifname "{ltm.IFACE}" ct state new drop'), 2)  # still protected inbound
        self.assertIn('ip saddr { 192.168.50.0/24 } tcp dport 8080 accept', off)
        self.assertIn('udp sport 68 udp dport 67 accept', rules)
        self.assertNotIn('udp dport { 67', rules)

    def test_loaded_means_all_three_chains(self):
        # as `nft list table` prints the rules (it drops "type" from the reject, and names the priority)
        listed = ltm.killswitch_rules(8080, ['192.168.50.0/24']).split('delete table')[1].replace(
            'priority 0;', 'priority filter;').replace('icmpx type admin-prohibited', 'icmpx admin-prohibited')
        cases = {
            'whole': (listed, True),
            'forward chain flushed': (listed.replace('\t\toifname "wg-labtunnel" accept\n\t\tct direction reply accept', ''), False),
            'forward chain emptied': (listed[:listed.index('chain forward')] + 'chain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n'
                                      + listed[listed.index('\tchain input'):], False),
            'input chain gone': (listed[:listed.index('\tchain input')] + '}\n', False),
            'output chain flushed': (listed[:listed.index('oifname "lo"')] + listed[listed.index('\tchain forward'):], False),
            'policy accept': (listed.replace('policy drop', 'policy accept'), False),
        }
        for name, (out, want) in cases.items():
            with self.subTest(name), mock.patch.object(ltm, 'run', lambda *a, **k: (0, out, '')):
                self.assertIs(ltm.killswitch_loaded(), want)
        with mock.patch.object(ltm, 'run', lambda *a, **k: (1, '', 'No such file or directory')):
            self.assertFalse(ltm.killswitch_loaded())

    @unittest.skipUnless(shutil.which('nft') and shutil.which('unshare'), 'needs nft and unshare')
    def test_nft_accepts_rules(self):
        for allowed in (['192.168.50.0/24'], ['0.0.0.0/0'], ['10.0.0.0/8', '192.168.1.5/32', 'fd00::/8'], ['::/0']):
            with self.subTest(allowed):
                path = Path(TMP) / 'ks.nft'
                path.write_text(ltm.killswitch_rules(8080, allowed) + ltm.killswitch_rules(8080, allowed, enabled=False))
                p = subprocess.run(['unshare', '-rn', 'nft', '-c', '-f', str(path)], capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)


class Flows(unittest.TestCase):
    """Switching, editing and removing VPNs, with the tunnel and the leak checks faked:
    a VPN "works" unless its server address is in self.dead."""

    def setUp(self):
        for d in (ltm.ETC_DIR, ltm.STATE_DIR, ltm.WG_DIR):
            shutil.rmtree(d, ignore_errors=True)
        ltm.STATE_DIR.mkdir(parents=True)
        self.dead, self.ups, self.endpoint = set(), 0, None
        fakes = {
            'resolve_host': lambda host: host,
            'tunnel_up': self.fake_up,
            'tunnel_down': lambda: setattr(self, 'endpoint', None),
            'wait_tunnel': self.fake_wait,
            'leak_checks': self.fake_checks,
            'list_interfaces': lambda: ([], ''),
            'live_stats': lambda: None,
            'run': lambda *a, **k: (1, '', ''),
        }
        for name, fake in fakes.items():
            patcher = mock.patch.object(ltm, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = ltm.App({'port': 8080, 'allowed': ['192.168.0.0/16'],
                           'password': ltm.hash_password('x' * 8), 'secret': '00' * 32})
        self.app.api_add({'name': 'A', 'config': conf(Endpoint='203.0.113.1:51820')})
        self.app.api_add({'name': 'B', 'config': conf(Endpoint='203.0.113.2:51820')})

    def fake_up(self, text):
        ltm.write_file(ltm.ACTIVE_CONF, text)
        self.ups += 1
        self.endpoint = text.split('Endpoint = ')[1].split(':')[0]

    def fake_wait(self, seconds=15):
        if self.endpoint in self.dead:
            raise ltm.ConfigError('The VPN server did not answer.')

    def fake_checks(self, connected, home_ip, killswitch_on=True):
        ok = self.endpoint is not None and self.endpoint not in self.dead
        return {'at': 0, 'level': 'ok' if ok else 'down', 'publicIp': None,
                'checks': [{'id': 'tunnel', 'name': 'Tunnel', 'level': 'ok' if ok else 'warn', 'text': '', 'how': ''}]}

    def connect(self, vid):
        return self.app.api_connect({'id': vid})

    @staticmethod
    def no_dns(host):
        raise ltm.ConfigError('Could not look up the VPN server.')

    def test_failed_switch_goes_back_to_a_working_vpn(self):
        self.connect('a')
        self.dead.add('203.0.113.2')
        with self.assertRaisesRegex(ltm.ConfigError, 'Went back to A'):
            self.connect('b')
        self.assertEqual((self.app.active, self.endpoint), ('a', '203.0.113.1'))

    def test_failed_switch_from_a_dead_vpn_stays_on_the_new_one(self):
        self.connect('a')
        self.dead.update({'203.0.113.1', '203.0.113.2'})
        self.app.run_checks()
        with self.assertRaisesRegex(ltm.ConfigError, 'will keep trying'):
            self.connect('b')
        self.assertEqual(self.app.active, 'b')

    def test_new_config_for_the_vpn_in_use_must_work(self):
        self.connect('a')
        self.dead.add('203.0.113.9')
        with self.assertRaisesRegex(ltm.ConfigError, 'not changed'):
            self.app.api_add({'replace': 'a', 'name': 'A', 'config': conf(Endpoint='203.0.113.9:51820')})
        self.assertEqual(ltm.read_vpn('a')[1].host, '203.0.113.1')
        self.assertEqual(self.endpoint, '203.0.113.1')

    def test_new_config_for_a_dead_vpn_in_use_is_kept(self):
        self.connect('a')
        self.dead.update({'203.0.113.1', '203.0.113.9'})
        self.app.run_checks()
        res = self.app.api_add({'replace': 'a', 'name': 'A', 'config': conf(Endpoint='203.0.113.9:51820')})
        self.assertIn('will keep trying', res['connectError'])
        self.assertEqual(ltm.read_vpn('a')[1].host, '203.0.113.9')

    def test_rename_only_does_not_reconnect(self):
        self.connect('a')
        ups = self.ups
        res = self.app.api_add({'replace': 'a', 'name': 'Work', 'config': ''})
        self.assertEqual((res['id'], self.ups), ('a', ups))
        self.assertEqual(ltm.read_vpn('a')[0], 'Work')

    def test_remove_and_disconnect(self):
        self.connect('a')
        self.app.api_remove({'id': 'a'})
        self.assertIsNone(self.app.active)
        self.assertFalse(ltm.vpn_file('a').exists() or ltm.ACTIVE_CONF.exists())
        with self.assertRaisesRegex(ltm.ConfigError, 'no longer exists'):
            self.app.api_remove({'id': 'a'})
        self.connect('b')
        self.app.api_disconnect({})
        self.assertIsNone(self.app.active)
        self.assertEqual(ltm.read_json(ltm.STATE_FILE, {})['active'], None)

    def test_failed_lookup_leaves_the_working_tunnel_alone(self):
        self.connect('a')
        ups = self.ups
        with mock.patch.object(ltm, 'resolve_host', self.no_dns), \
                self.assertRaisesRegex(ltm.ConfigError, 'Still connected to A'):
            self.connect('b')
        self.assertEqual((self.app.active, self.ups, self.endpoint), ('a', ups, '203.0.113.1'))

    def test_failed_switch_does_not_leave_the_other_vpn_running_under_its_name(self):
        self.connect('a')
        self.dead.add('203.0.113.1')
        self.app.run_checks()  # A is known not to work: nothing to go back to
        with mock.patch.object(ltm, 'resolve_host', self.no_dns), self.assertRaisesRegex(ltm.ConfigError, 'will keep trying'):
            self.connect('b')
        self.assertEqual((self.app.active, self.endpoint), ('b', None))  # A's tunnel is gone; B is retried
        self.dead.clear()
        self.connect('a')  # reconnecting the VPN in use while lookups fail leaves its tunnel alone
        with mock.patch.object(ltm, 'resolve_host', self.no_dns), self.assertRaises(ltm.ConfigError):
            self.connect('a')
        self.assertEqual((self.app.active, self.endpoint), ('a', '203.0.113.1'))

    def test_checks_are_timed_on_the_monotonic_clock(self):
        self.app.run_checks()
        due = self.app.next_check - ltm.time.monotonic()
        self.assertTrue(0 < due <= self.app.interval)
        with mock.patch.object(ltm.time, 'time', lambda: 0.0):  # the VM's clock was set far back
            self.assertTrue(0 < self.app.next_check - ltm.time.monotonic() <= self.app.interval)
        self.app.api_settings({'interval': 60})  # longer: the check that was due stays due
        self.assertTrue(0 < self.app.next_check - ltm.time.monotonic() <= due)
        self.app.run_checks()
        self.assertTrue(50 < self.app.next_check - ltm.time.monotonic() <= 60)
        self.app.api_settings({'interval': 5})   # shorter: the next check comes sooner
        self.assertTrue(0 < self.app.next_check - ltm.time.monotonic() <= 5)
        self.assertEqual(self.app.last_reconnect, float('-inf'))  # so a reconnect is never held back after boot

    def test_killswitch_toggle_is_saved(self):
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, '', '')):
            self.app.api_killswitch({'on': False})
            self.assertFalse(self.app.killswitch_on)
            self.assertIs(ltm.read_json(ltm.STATE_FILE, {})['killswitch'], False)
            self.app.api_killswitch({'on': True})
        self.assertIs(ltm.read_json(ltm.STATE_FILE, {})['killswitch'], True)
        with self.assertRaises(ltm.ConfigError):
            self.app.api_killswitch({'on': 'no'})

    def test_history_keeps_the_worst_per_slot(self):
        slot = ltm.HISTORY_SLOT
        with self.app.lock:
            self.app.history.clear()
            for at, level, fails in ((slot * 10, 'ok', ''), (slot * 10 + 5, 'leak', 'DNS'), (slot * 10 + 9, 'ok', ''),
                                     (slot * 11, 'down', ''), (slot * (11 + ltm.HISTORY_LEN), 'ok', '')):
                self.app._add_to_history(at, level, fails)
        self.app._save_history()
        self.assertEqual(sorted(self.app.history), [11 + ltm.HISTORY_LEN])  # older slots dropped after 3 hours
        app2 = ltm.App(self.app.settings)
        with mock.patch.object(ltm.time, 'time', lambda: slot * (11 + ltm.HISTORY_LEN)):
            self.assertEqual(list(app2._load_history()), [11 + ltm.HISTORY_LEN])

    def test_turning_the_killswitch_on_logs_no_false_warning(self):
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, '', '')), mock.patch.object(ltm.log, 'error') as error:
            self.app.api_killswitch({'on': False})
            self.app.api_killswitch({'on': True})
        # no "Could not load the kill switch" for a load that worked
        self.assertFalse([c for c in error.call_args_list if 'Could not load' in str(c)], error.call_args_list)
        texts = [e['text'] for e in self.app.events]
        self.assertTrue(any('turned on' in t for t in texts))
        self.assertFalse(any('were missing' in t for t in texts))

    def test_a_turned_off_killswitch_is_not_named_as_a_leak(self):
        def checks(connected, home_ip, killswitch_on=True):
            fail = lambda cid, name: {'id': cid, 'name': name, 'level': 'fail', 'text': '', 'how': ''}
            return {'at': 1000.0, 'level': 'leak', 'publicIp': None,
                    'checks': [fail('killswitch', 'Kill switch'), fail('dns', 'DNS')]}
        self.app.killswitch_on = False
        with mock.patch.object(ltm, 'leak_checks', checks):
            self.app.run_checks()
        self.assertEqual(self.app.history[int(1000 // ltm.HISTORY_SLOT)]['fails'], 'DNS')
        self.assertIn('Leak detected: DNS', [e['text'] for e in self.app.events])

    def test_history_survives_clock_jumps_and_bad_files(self):
        with self.app.lock:
            self.app.history.clear()
            self.app._add_to_history(ltm.HISTORY_SLOT * 500, 'ok', '')    # clock was far ahead
            self.app._add_to_history(ltm.HISTORY_SLOT * 100, 'down', '')  # then set back
        self.assertEqual(list(self.app.history), [100])
        for junk in ('[1, "x", {"slot": "y"}, {"level": "ok"}]', '{"a": 1}', '"text"', 'not json'):
            ltm.HISTORY_FILE.write_text(junk)
            self.assertEqual(self.app._load_history(), {})

    def test_odd_state_file_does_not_stop_the_service(self):
        for junk in ('[1]', '"text"', '42', 'not json'):
            ltm.STATE_FILE.write_text(junk)
            app = ltm.App(self.app.settings)
            self.assertTrue(app.killswitch_on)
            self.assertIsNone(app.active)

    def test_rules_follow_the_choice_on_the_page(self):
        loaded = []
        fake_run = lambda cmd, stdin=None, **k: loaded.append(stdin) or (0, '', '')
        with mock.patch.object(ltm, 'run', fake_run), mock.patch.object(ltm, 'load_killswitch', lambda: (loaded.append('file'), (True, ''))[1]):
            ltm.write_file(ltm.STATE_FILE, '{"killswitch": false}')
            ltm.apply_killswitch(ltm.killswitch_rules(8080, ['10.0.0.0/8']), 8080, ['10.0.0.0/8'])
            ltm.write_file(ltm.STATE_FILE, '{"killswitch": true}')
            ltm.apply_killswitch(ltm.killswitch_rules(8080, ['10.0.0.0/8']), 8080, ['10.0.0.0/8'])
        self.assertNotIn('hook output', loaded[0])   # off: the off variant was loaded
        self.assertEqual(loaded[1], 'file')          # on: the file
        self.assertIn('hook output', ltm.KILLSWITCH_FILE.read_text())  # the file always holds the "on" rules

    def test_live_config_names_its_vpn(self):
        self.connect('b')
        self.assertEqual(ltm.live_vpn_id(), 'b')


class PublicIp(unittest.TestCase):
    """Finding the public IP when a VPN provider blocks some of the services that tell it."""

    TRACE = 'fl=1f1\nh=1.1.1.1\nip=203.0.113.77\nts=1.0\nloc=EE\nwarp=off\n'

    def setUp(self):
        ltm._asked_first = (0, 0.0)
        self.asked = []
        self.answers = {}  # server -> an exception to raise; servers not listed answer

    def fake_ask(self, server, path, mark=None, timeout=5):
        self.asked.append(server)
        if server in self.answers:
            raise self.answers[server]
        return {'ip': '203.0.113.77', 'loc': 'EE', 'ms': 1, 'to': '198.51.100.9', 'by': server}

    def test_blocked_service_falls_back_to_the_next(self):
        self.answers['1.1.1.1'] = REFUSED
        with mock.patch.object(ltm, 'ask_ip', self.fake_ask):
            self.assertEqual(ltm.public_ip()['by'], 'cloudflare.com')
            self.assertEqual(self.asked, ['1.1.1.1', 'cloudflare.com'])
            self.asked.clear()
            ltm.public_ip()
            self.assertEqual(self.asked, ['cloudflare.com'])  # the one that worked is asked first now
            self.answers['cloudflare.com'] = TimeoutError()
            self.asked.clear()
            self.assertEqual(ltm.public_ip()['by'], 'checkip.amazonaws.com')
            self.assertEqual(self.asked, ['cloudflare.com', 'checkip.amazonaws.com'])

    def test_the_remembered_service_is_forgotten_after_a_while(self):
        self.answers['1.1.1.1'] = REFUSED
        with mock.patch.object(ltm, 'ask_ip', self.fake_ask):
            ltm.public_ip()
            self.answers.clear()
            self.asked.clear()
            ltm.public_ip()
            self.assertEqual(self.asked, ['cloudflare.com'])
            ltm._asked_first = (1, ltm.time.monotonic() - 1)  # time's up
            for expected in (['1.1.1.1'], ['1.1.1.1']):  # from the top again, and it works again
                self.asked.clear()
                ltm.public_ip()
                self.assertEqual(self.asked, expected)
            # still blocked when the time is up: found again, and remembered again
            self.answers['1.1.1.1'] = REFUSED
            ltm.public_ip()
            ltm._asked_first = (1, ltm.time.monotonic() - 1)
            for expected in (['1.1.1.1', 'cloudflare.com'], ['cloudflare.com'], ['cloudflare.com']):
                self.asked.clear()
                ltm.public_ip()
                self.assertEqual(self.asked, expected)

    def test_no_service_answers(self):
        self.answers = {'1.1.1.1': REFUSED,
                        'cloudflare.com': TimeoutError(), 'checkip.amazonaws.com': TimeoutError()}
        with mock.patch.object(ltm, 'ask_ip', self.fake_ask), self.assertRaises(OSError) as ctx:
            ltm.public_ip()
        self.assertEqual(ltm.short_error(ctx.exception), 'connection refused, timed out')
        self.assertEqual(len(self.asked), len(ltm.IP_SERVICES))
        self.assertEqual(ltm._asked_first, (0, 0.0))

    def test_gives_up_when_the_time_is_spent(self):
        def slow(server, path, mark=None, timeout=5):
            self.asked.append(server)
            clock[0] += timeout
            raise TimeoutError()
        clock = [1000.0]
        with mock.patch.object(ltm, 'ask_ip', slow), mock.patch.object(ltm.time, 'monotonic', lambda: clock[0]), \
                self.assertRaises(OSError):
            ltm.public_ip(budget=10)
        self.assertEqual(self.asked, ['1.1.1.1', 'cloudflare.com'])  # 5 s each: no time left for a third
        self.assertLessEqual(clock[0] - 1000.0, 11)

    def test_home_ip_lookup_does_not_change_the_order(self):
        ltm._asked_first = remembered = (1, ltm.time.monotonic() + 60)
        self.answers['1.1.1.1'] = TimeoutError()
        with mock.patch.object(ltm, 'ask_ip', self.fake_ask):
            ltm.public_ip(mark=ltm.FWMARK)
        self.assertEqual((self.asked, ltm._asked_first), (['1.1.1.1', 'cloudflare.com'], remembered))

    def test_ask_ip_reads_both_kinds_of_answer(self):
        calls = []

        def get(ip, path, headers=None, mark=None, timeout=5, name=None):
            calls.append((ip, path, name))
            return self.TRACE if path == '/cdn-cgi/trace' else '203.0.113.78\n'
        with mock.patch.object(ltm, 'https_get', get), mock.patch.object(ltm, 'lookup', lambda name, mark, timeout: '198.51.100.9'):
            t = ltm.ask_ip('1.1.1.1', '/cdn-cgi/trace')
            self.assertEqual((t['ip'], t['loc'], t['to'], t['by']), ('203.0.113.77', 'EE', '1.1.1.1', '1.1.1.1/cdn-cgi/trace'))
            t = ltm.ask_ip('checkip.amazonaws.com', '/')
            self.assertEqual((t['ip'], t['loc'], t['to'], t['by']), ('203.0.113.78', '', '198.51.100.9', 'checkip.amazonaws.com'))
        self.assertEqual(calls, [('1.1.1.1', '/cdn-cgi/trace', None), ('198.51.100.9', '/', 'checkip.amazonaws.com')])
        for junk in ('<html>blocked</html>', 'a=b\nloc=EE\n', '', 'ip=not-an-ip\n'):
            with self.subTest(junk), mock.patch.object(ltm, 'https_get', lambda *a, **k: junk), \
                    self.assertRaisesRegex(OSError, 'unexpected answer'):
                ltm.ask_ip('1.1.1.1', '/cdn-cgi/trace')

    def test_lookup_reads_resolvectl(self):
        out = ('cloudflare.com: 104.16.132.229                 -- link: wg-labtunnel\n'
               '                104.16.133.229                 -- link: wg-labtunnel\n')
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, out, '')):
            self.assertEqual(ltm.lookup('cloudflare.com'), '104.16.132.229')
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, 'x.example: 198.51.100.7%eth0\n', '')):
            self.assertEqual(ltm.lookup('x.example'), '198.51.100.7')
        for code, text in ((1, ''), (0, ''), (0, 'x.example: 2001:db8::1 -- link: wg-labtunnel\n'), (124, out)):
            with self.subTest(text), mock.patch.object(ltm, 'run', lambda *a, **k: (code, text, 'failed')), \
                    self.assertRaisesRegex(OSError, 'could not look up'):
                ltm.lookup('x.example')

    def test_vpn_server_lookup_uses_the_second_dns_server(self):
        asked = []

        def get(ip, path, headers=None, mark=None, timeout=5, name=None):
            asked.append((ip, mark))
            if ip == '1.1.1.1' or not mark:
                raise REFUSED
            return '{"Status": 0, "Answer": [{"type": 5, "data": "x.example."}, {"type": 1, "data": "198.51.100.7"}]}'
        with mock.patch.object(ltm, 'https_get', get):
            self.assertEqual(ltm.resolve_host('vpn.example'), '198.51.100.7')
            self.assertEqual(asked, [('1.1.1.1', None), ('8.8.8.8', None), ('1.1.1.1', ltm.FWMARK), ('8.8.8.8', ltm.FWMARK)])
            self.assertEqual(ltm.resolve_host('203.0.113.5'), '203.0.113.5')
            self.assertEqual(ltm.lookup('vpn.example', mark=ltm.FWMARK), '198.51.100.7')
        servfail = lambda ip, *a, **k: ('{"Status": 2}' if ip == '1.1.1.1' else
                                          '{"Status": 0, "Answer": [{"type": 1, "data": "198.51.100.8"}]}')
        with mock.patch.object(ltm, 'https_get', servfail):  # the first server fails: the second is asked
            self.assertEqual(ltm.resolve_host('vpn.example'), '198.51.100.8')
        for junk in ('[]', '{"Answer": "x"}', '{"Status": 0, "Answer": [1, {"type": 1}, {"type": 1, "data": 5}]}',
                     '{"Status": 3}', '{"Status": 0, "Answer": [{"type": 1, "data": "fe80::1%eth0"}]}', 'not json'):
            with self.subTest(junk), mock.patch.object(ltm, 'https_get', lambda *a, **k: junk), \
                    self.assertRaisesRegex(ltm.ConfigError, 'Could not look up'):
                ltm.resolve_host('vpn.example')

    def checks(self, **fakes):
        """leak_checks() on a VM whose tunnel is up and working, with some probes replaced."""
        defaults = {
            'killswitch_loaded': lambda: True, 'link_exists': lambda name: True,
            'route_dev': lambda dst: ltm.IFACE, 'handshake_age': lambda: 12,
            'dns_probe': lambda: ('203.0.113.77', ltm.IFACE, None), 'ask_ip': self.fake_ask,
        }
        with contextlib.ExitStack() as stack:
            for name, fake in {**defaults, **fakes}.items():
                stack.enter_context(mock.patch.object(ltm, name, fake))
            result = ltm.leak_checks(True, '192.0.2.45')
        return result, {c['id']: c for c in result['checks']}

    def test_working_vpn_that_blocks_a_service_is_not_reported_as_down(self):
        self.answers = {'1.1.1.1': REFUSED,
                        ltm.CHECK_IP6: OSError(101, 'Network is unreachable')}
        result, checks = self.checks()
        self.assertEqual((result['level'], result['publicIp']), ('ok', {'ip': '203.0.113.77', 'where': 'EE'}))
        self.assertEqual(checks['ip']['how'], 'cloudflare.com')

    def test_no_internet_through_the_vpn_says_why(self):
        self.answers = {s: REFUSED for s, _ in ltm.IP_SERVICES}
        self.answers[ltm.CHECK_IP6] = OSError(101, 'Network is unreachable')
        result, checks = self.checks()
        self.assertEqual((result['level'], checks['ip']['level']), ('down', 'warn'))
        self.assertEqual(checks['ip']['text'], 'No internet through the VPN (connection refused)')

    def test_leaks_are_still_caught_with_any_service(self):
        self.answers = {'1.1.1.1': REFUSED,
                        ltm.CHECK_IP6: OSError(101, 'Network is unreachable')}
        # the answered request went to 198.51.100.9: routed outside the tunnel
        result, checks = self.checks(route_dev=lambda dst: 'eth0' if dst == '198.51.100.9' else ltm.IFACE)
        self.assertEqual((result['level'], checks['ip']['level']), ('leak', 'fail'))
        self.assertIn('outside the tunnel', checks['ip']['text'])
        # the service saw the home IP
        home = lambda server, path, mark=None, timeout=5: {**self.fake_ask(server, path), 'ip': '192.0.2.45'}
        result, checks = self.checks(ask_ip=home)
        self.assertEqual((result['level'], checks['ip']['level']), ('leak', 'fail'))
        self.assertIn('home IP', checks['ip']['text'])

    def test_wait_tunnel_accepts_a_vpn_that_blocks_a_service(self):
        self.answers['1.1.1.1'] = REFUSED
        with mock.patch.object(ltm, 'ask_ip', self.fake_ask), mock.patch.object(ltm, 'route_dev', lambda dst: ltm.IFACE):
            ltm.wait_tunnel(seconds=2)  # no ConfigError
        self.answers = {s: REFUSED for s, _ in ltm.IP_SERVICES}
        with mock.patch.object(ltm, 'ask_ip', self.fake_ask), mock.patch.object(ltm, 'handshake_age', lambda: 3), \
                mock.patch.object(ltm.time, 'sleep', lambda s: None), \
                self.assertRaisesRegex(ltm.ConfigError, r'no internet traffic gets through it \(connection refused\)'):
            ltm.wait_tunnel(seconds=0.2)


class Misc(unittest.TestCase):
    def test_formatting(self):
        self.assertEqual(ltm.ago(42), '42s')
        self.assertEqual(ltm.ago(185), '3m 5s')
        self.assertEqual(ltm.size(1536), '1.5 KiB')
        self.assertEqual(ltm.size(10), '10 B')

    def test_write_file_is_private_and_atomic(self):
        path = Path(TMP) / 'sub' / 'f.json'
        ltm.write_file(path, 'one')
        ltm.write_file(path, 'two')
        self.assertEqual(path.read_text(), 'two')
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual([p.name for p in path.parent.iterdir()], ['f.json'])

    def test_wg_peer_parsing(self):
        dump = (f'{KEY1}\t{KEY2}\t0\t51820\n'
                f'{KEY3}\t(none)\t198.51.100.1:51820\t0.0.0.0/0,::/0\t1700000000\t1536\t2048\toff\n')
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, dump, '')):
            self.assertEqual(ltm.wg_peer(), {'endpoint': '198.51.100.1:51820', 'handshake': 1700000000,
                                            'rx': 1536, 'tx': 2048})
            self.assertEqual(ltm.live_stats()['received'], '1.5 KiB')
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, dump.replace('1700000000', '0'), '')):
            self.assertIsNone(ltm.wg_peer()['handshake'])
            self.assertIsNone(ltm.handshake_age())
        with mock.patch.object(ltm, 'run', lambda *a, **k: (1, '', 'No such device')):
            self.assertIsNone(ltm.wg_peer())

    def test_dns_probe_parsing(self):
        out = ('whoami.akamai.net: 198.51.100.53                    -- link: wg-labtunnel\n\n'
               '-- Information acquired via protocol DNS in 23.1ms.\n')
        real_run = ltm.run
        try:
            ltm.run = lambda *a, **k: (0, out, '')
            self.assertEqual(ltm.dns_probe(), ('198.51.100.53', 'wg-labtunnel', None))
            ltm.run = lambda *a, **k: (0, 'whoami.akamai.net: 198.51.100.53%eth0\n', '')
            self.assertEqual(ltm.dns_probe(), ('198.51.100.53', 'eth0', None))
            ltm.run = lambda *a, **k: (1, '', 'whoami.akamai.net: resolve call failed: All attempts to contact name servers failed')
            self.assertEqual(ltm.dns_probe(), (None, None, 'All attempts to contact name servers failed'))
        finally:
            ltm.run = real_run


if __name__ == '__main__':
    unittest.main()
