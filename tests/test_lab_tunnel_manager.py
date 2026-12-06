"""Unit tests for lab_tunnel_manager.py. Run from the project folder: python3 -m unittest -v"""
import base64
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
        }
        for expected, text in cases.items():
            with self.subTest(expected):
                with self.assertRaises(ltm.ConfigError) as ctx:
                    ltm.parse_wg(text)
                self.assertIn(expected, str(ctx.exception))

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

        def no_dns(host):
            raise ltm.ConfigError('Could not look up the VPN server.')
        with mock.patch.object(ltm, 'resolve_host', no_dns), \
                self.assertRaisesRegex(ltm.ConfigError, 'Still connected to A'):
            self.connect('b')
        self.assertEqual((self.app.active, self.ups, self.endpoint), ('a', ups, '203.0.113.1'))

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
        with mock.patch.object(ltm, 'run', lambda *a, **k: (0, '', '')):
            self.app.api_killswitch({'on': False})
            self.app.api_killswitch({'on': True})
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
