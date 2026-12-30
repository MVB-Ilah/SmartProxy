import asyncio
import ipaddress
import pathlib
import tempfile
import time
import unittest

import smartproxy as sp


async def origin(r, w):
    """Fake website: answers TLS-looking data with a TLS-looking record, else echoes as HTTP."""
    data = await r.read(65536)
    if data[:1] == b'\x16':
        w.write(b'\x16' + data)
    else:
        w.write(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(data) + data)
    await w.drain()
    w.close()


async def sp_echo(r, w):
    while data := await r.read(65536):
        w.write(data)
    w.close()


async def bad_origin(r, w):
    """Block page server: answers a TLS hello with plain HTTP."""
    await r.read(65536)
    w.write(b'HTTP/1.1 403 Forbidden\r\n\r\n')
    await w.drain()
    w.close()


def answers(*ips, calls=None):
    """Fake DNS lookup that returns these IPs (and counts its calls in the list `calls`)."""
    async def lookup(host):
        if calls is not None:
            calls.append(host)
        return list(ips)
    return lookup


def failing_direct(*bad, calls=None):
    """open_direct that refuses the given hosts and connects to anything else."""
    real = sp.open_direct

    async def direct(host, port):
        if calls is not None:
            calls.append(host)
        if host in bad:
            raise TimeoutError('connect timeout')
        return await real(host, port)
    return direct


class SmartProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        sp.blocked.clear()
        sp.forced.clear()
        sp.direct.clear()
        sp.rerouted.clear()
        self.hooks = (sp.open_direct, sp.system_dns, sp.public_dns)
        self.real_open_served, self.real_stays_inside = sp.open_served, sp.stays_inside
        sp.stays_inside = lambda host: False  # the fake sites are on localhost, which never detours
        sp.open_served = asyncio.open_connection  # the fake sites are on loopback, which --serve refuses
        sp.public_dns = answers()  # tests never query the real 1.1.1.1
        self.tmp = tempfile.TemporaryDirectory()
        sp.LEARNED_FILE = pathlib.Path(self.tmp.name, 'learned.txt')
        sp.FORCED_FILE = pathlib.Path(self.tmp.name, 'blocked.txt')
        sp.DIRECT_FILE = pathlib.Path(self.tmp.name, 'direct.txt')
        sp.DEVICES_FILE = pathlib.Path(self.tmp.name, 'devices.txt')
        sp.PORTS_FILE = pathlib.Path(self.tmp.name, 'ports.txt')
        self.real_ask = sp.ask_my_ip
        sp.ask_my_ip = self.no_ip  # tests never ask the real service
        sp._my_ip[:] = None, 0.0
        sp.my_public_ips.clear()
        sp.told.clear()
        self.servers = []
        self.origin_port = await self.start(origin)
        self.socks_port = await self.start(sp.socks_serve)
        sp.SOCKS = ('127.0.0.1', self.socks_port)
        self.proxy_port = await self.start(sp.handle)

    async def asyncTearDown(self):
        sp.open_direct, sp.system_dns, sp.public_dns = self.hooks
        sp.ask_my_ip, sp.NO_HTTP_DETOUR = self.real_ask, False
        sp.open_served, sp.stays_inside = self.real_open_served, self.real_stays_inside
        for s in self.servers:
            s.close()
        self.tmp.cleanup()

    async def no_ip(self):
        return []

    async def ask(self, host, port, source=None):
        """One SOCKS request; returns the server's answer to the greeting and its reply code (None = closed)."""
        r, w = await asyncio.open_connection('127.0.0.1', self.socks_port, local_addr=source and (source, 0))
        try:
            w.write(b'\x05\x01\x00')
            auth = await asyncio.wait_for(r.readexactly(2), 3)
            if auth != b'\x05\x00':
                return auth, None
            w.write(b'\x05\x01\x00\x03' + bytes([len(host)]) + host.encode() + port.to_bytes(2, 'big'))
            return auth, (await asyncio.wait_for(r.readexactly(10), 3))[1]
        finally:
            w.close()

    async def test_serve_only_allowed_devices(self):
        logs = []
        real_log, sp.on_log = sp.on_log, logs.append
        try:
            for _ in range(2):
                self.assertEqual(await self.ask('127.0.0.1', self.origin_port, '127.0.0.5'), (b'\x05\xff', None))
            self.assertEqual(len([l for l in logs if 'REFUSED device 127.0.0.5' in l]), 1)  # said once
            sp.DEVICES_FILE.write_text('# mine\n127.0.0.5 # laptop\n')  # works without a restart
            self.assertEqual(await self.ask('127.0.0.1', self.origin_port, '127.0.0.5'), (b'\x05\x00', 0))
            self.assertEqual((await self.ask('127.0.0.1', self.origin_port, '127.0.0.6'))[0], b'\x05\xff')
        finally:
            sp.on_log = real_log
        self.assertEqual((sp.served, sp.refusing), (0, 0))

    async def test_client_explains_a_refusal(self):
        async def not_you(r, w):
            await r.readexactly(3)
            w.write(b'\x05\xff')
        sp.SOCKS = ('127.0.0.1', await self.start(not_you))
        with self.assertRaisesRegex(OSError, 'not allowed this one'):
            await sp.open_socks('x.com', 443)

    async def test_serve_refuses_risky_ports(self):
        tried = []

        async def fake_open(host, port):
            tried.append(port)
            raise OSError('down')
        sp.open_served = fake_open
        for port, code in ((22, 2), (25, 2), (445, 2), (3389, 2), (443, 5), (5443, 5)):
            self.assertEqual((await self.ask('example.com', port))[1], code, port)
        sp.PORTS_FILE.write_text('22\n')
        self.assertEqual((await self.ask('example.com', 22))[1], 5)
        self.assertEqual(tried, [443, 5443, 22])

    async def test_serve_refuses_own_public_ip(self):
        asked = []

        async def mine():
            asked.append(1)
            return ['8.8.4.4']
        sp.ask_my_ip = mine
        sp.open_served = self.real_open_served
        sp.system_dns = answers('8.8.4.4')
        for host in ('router.example', '8.8.4.4'):
            self.assertEqual((await self.ask(host, 80))[1], 2, host)
        self.assertEqual(len(asked), 1)  # remembered
        self.assertTrue(sp.is_internal('::ffff:8.8.4.4'))
        self.assertFalse(sp.is_internal('8.8.8.8'))

    async def test_no_http_detour(self):
        sp.NO_HTTP_DETOUR = True
        sp.open_direct = failing_direct('localhost')
        used = []
        real = sp.open_socks

        async def spy(host, port):
            used.append(host)
            return await real(host, port)
        sp.open_socks = spy
        try:
            sp.forced.add('forced.test')
            for host in ('localhost', 'localhost', 'forced.test'):
                with self.assertRaisesRegex(OSError, 'unencrypted'):
                    await sp.pick(host, self.origin_port, b'GET / HTTP/1.1\r\n\r\n')
            self.assertEqual(used, [])
            self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')  # TLS still detours
            self.assertEqual(used, ['localhost'])
        finally:
            sp.open_socks = real

    async def start(self, handler):
        s = await asyncio.start_server(handler, '127.0.0.1', 0)
        self.servers.append(s)
        return s.sockets[0].getsockname()[1]

    async def connect_via_proxy(self, host):
        r, w = await asyncio.open_connection('127.0.0.1', self.proxy_port)
        w.write(f'CONNECT {host}:{self.origin_port} HTTP/1.1\r\n\r\n'.encode())
        self.assertIn(b'200', await r.readuntil(b'\r\n\r\n'))
        w.write(b'\x16hello')
        reply = await asyncio.wait_for(r.read(65536), 5)
        w.close()
        return reply

    async def test_direct_when_not_blocked(self):
        self.assertEqual(await self.connect_via_proxy('127.0.0.1'), b'\x16\x16hello')
        self.assertNotIn('127.0.0.1', sp.blocked)

    async def test_falls_back_to_socks_when_blocked(self):
        real = sp.open_direct

        async def fail_localhost(host, port):
            if host == 'localhost':
                raise ConnectionResetError('blocked')
            return await real(host, port)
        sp.open_direct = fail_localhost
        try:
            self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')
            self.assertIn('localhost', sp.blocked)
            self.assertEqual(sp.LEARNED_FILE.read_text(), 'localhost\n')
        finally:
            sp.open_direct = real

    async def test_lists_survive_restart(self):
        sp.blocked['a.com'] = 0
        sp.forced.add('b.com')
        sp.save_learned()
        sp.save_forced()
        sp.blocked.clear()
        sp.forced.clear()
        sp.load_lists()
        self.assertEqual(sp.forced, {'b.com'})
        self.assertAlmostEqual(sp.blocked['a.com'], time.time(), delta=5)  # via tailnet right away

    async def test_forced_domain_skips_direct(self):
        sp.forced.add('localhost')

        async def never(host, port):
            raise AssertionError('direct should not be tried')
        real, sp.open_direct = sp.open_direct, never
        try:
            self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')
        finally:
            sp.open_direct = real

    async def test_never_detour_stays_on_this_network(self):
        sp.DIRECT_FILE.write_text('corp.test\n')
        sp.load_lists()
        sp.forced.add('corp.test')
        calls, asked = [], []
        sp.open_direct = failing_direct('www.corp.test', calls=calls)
        sp.system_dns = answers('10.1.2.3')
        sp.public_dns = answers('127.0.0.1', calls=asked)

        async def no_socks(host, port):
            raise AssertionError('must not use the tailnet')
        real, sp.open_socks = sp.open_socks, no_socks
        try:
            with self.assertRaises(TimeoutError):
                await sp.pick('www.corp.test', 443, b'\x16hello')
        finally:
            sp.open_socks = real
        self.assertEqual((calls, asked), (['www.corp.test'], []))

    async def test_internal_sites_never_detour(self):
        sp.stays_inside = self.real_stays_inside
        sp.forced.add('nas')
        calls, asked = [], []
        sp.open_direct = failing_direct('nas', 'printer.local', '192.168.1.5', calls=calls)
        sp.system_dns = answers('10.1.2.3')
        sp.public_dns = answers('127.0.0.1', calls=asked)

        async def no_socks(host, port):
            raise AssertionError('must not use the tailnet')
        real, sp.open_socks = sp.open_socks, no_socks
        try:
            for host in ('nas', 'printer.local', '192.168.1.5'):
                with self.assertRaises(TimeoutError):
                    await sp.pick(host, 80, b'GET / HTTP/1.1\r\n\r\n')
        finally:
            sp.open_socks = real
        self.assertEqual((calls, asked), (['nas', 'printer.local', '192.168.1.5'], []))

    async def test_serve_limits(self):
        old = sp.MAX_SERVED, sp.HANDSHAKE, sp.IDLE
        try:
            sp.HANDSHAKE = 0.3
            r, w = await asyncio.open_connection('127.0.0.1', self.socks_port)
            self.assertEqual(await asyncio.wait_for(r.read(), 3), b'')  # says nothing: dropped
            w.close()

            sp.HANDSHAKE, sp.IDLE = 30, 0.5
            echo_port = await self.start(sp_echo)
            r, w = await asyncio.open_connection('127.0.0.1', self.socks_port)
            w.write(b'\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01' + echo_port.to_bytes(2, 'big'))
            await r.readexactly(12)
            for _ in range(6):  # busy for longer than IDLE: stays open
                w.write(b'x')
                self.assertEqual(await asyncio.wait_for(r.readexactly(1), 3), b'x')
                await asyncio.sleep(0.2)
            self.assertEqual(await asyncio.wait_for(r.read(), 3), b'')  # then quiet: closed
            w.close()
            await asyncio.sleep(0.1)
            self.assertEqual(sp.served, 0)

            sp.IDLE, sp.MAX_SERVED = 60, 1
            r1, w1 = await asyncio.open_connection('127.0.0.1', self.socks_port)
            w1.write(b'\x05\x01\x00')
            self.assertEqual(await r1.readexactly(2), b'\x05\x00')
            r2, w2 = await asyncio.open_connection('127.0.0.1', self.socks_port)
            self.assertEqual(await asyncio.wait_for(r2.read(), 3), b'')  # one too many
            w1.close()
            w2.close()
            await asyncio.sleep(0.1)
            r3, w3 = await asyncio.open_connection('127.0.0.1', self.socks_port)
            w3.write(b'\x05\x01\x00')
            self.assertEqual(await asyncio.wait_for(r3.readexactly(2), 3), b'\x05\x00')  # the place is free again
            w3.close()
        finally:
            sp.MAX_SERVED, sp.HANDSHAKE, sp.IDLE = old

    async def test_serve_refuses_internal_addresses(self):
        sp.open_served = self.real_open_served
        for host in ('127.0.0.1', 'localhost'):
            r, w = await asyncio.open_connection('127.0.0.1', self.socks_port)
            w.write(b'\x05\x01\x00\x05\x01\x00\x03' + bytes([len(host)]) + host.encode() + self.origin_port.to_bytes(2, 'big'))
            self.assertEqual((await r.readexactly(12))[3], 2, host)
            w.close()

    async def test_block_page_reply_counts_as_blocked(self):
        port = await self.start(bad_origin)
        with self.assertRaises(OSError):
            await sp.try_direct('127.0.0.1', port, b'\x16hello')

    async def test_vpn_internal_ip_unreachable_uses_public_dns(self):
        # like dangnhap.demozone.vn on the VPN: internal IP times out, the public one answers
        calls, logs = [], []
        sp.system_dns = answers('10.2.65.167')
        sp.public_dns = answers('127.0.0.1')
        sp.open_direct = failing_direct('intranet.test', calls=calls)
        real_log, sp.on_log = sp.on_log, logs.append
        try:
            self.assertEqual(await self.connect_via_proxy('intranet.test'), b'\x16\x16hello')
        finally:
            sp.on_log = real_log
        self.assertNotIn('intranet.test', sp.blocked)
        self.assertEqual(sp.rerouted['intranet.test'][0], '127.0.0.1')
        self.assertTrue(any('DNS intranet.test: 10.2.65.167' in l and '127.0.0.1' in l for l in logs))
        calls.clear()
        self.assertEqual(await self.connect_via_proxy('intranet.test'), b'\x16\x16hello')
        self.assertEqual(calls, ['127.0.0.1'])  # next visit: straight to the public IP, no wait

    async def test_remembered_ip_that_fails_is_forgotten(self):
        calls = []
        sp.rerouted['localhost'] = ('127.0.0.2', time.time())
        sp.open_direct = failing_direct('127.0.0.2', calls=calls)
        self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')
        self.assertNotIn('localhost', sp.rerouted)
        self.assertEqual(calls, ['127.0.0.2', 'localhost'])

    async def test_public_ip_from_machine_dns_is_a_real_block(self):
        queries = []
        sp.system_dns = answers('117.6.146.36')
        sp.public_dns = answers('1.2.3.4', calls=queries)
        sp.open_direct = failing_direct('localhost')
        self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')
        self.assertEqual(queries, [])  # no public DNS query, straight to tailnet
        self.assertIn('localhost', sp.blocked)

    async def test_public_dns_failing_falls_back_to_tailnet(self):
        async def timeout(host):
            raise TimeoutError('DNS timeout')
        sp.system_dns = answers('10.0.0.5')
        sp.public_dns = timeout
        sp.open_direct = failing_direct('localhost')
        self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')
        self.assertIn('localhost', sp.blocked)

    async def test_public_dns_with_same_internal_answer_is_not_tried(self):
        calls = []
        sp.system_dns = answers('10.0.0.5')
        sp.public_dns = answers('10.0.0.5')
        sp.open_direct = failing_direct('localhost', calls=calls)
        self.assertEqual(await self.connect_via_proxy('localhost'), b'\x16\x16hello')
        self.assertEqual(calls, ['localhost'])

    async def test_ip_address_target_skips_dns(self):
        queries = []
        sp.system_dns = answers('10.0.0.5', calls=queries)
        sp.open_direct = failing_direct('127.0.0.1')
        await self.connect_via_proxy('127.0.0.1')
        self.assertEqual(queries, [])

    async def test_plain_http_forces_connection_close(self):
        r, w = await asyncio.open_connection('127.0.0.1', self.proxy_port)
        w.write(f'GET http://127.0.0.1:{self.origin_port}/x HTTP/1.1\r\n'
                f'Host: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n'.encode())
        body = await asyncio.wait_for(r.read(), 5)
        w.close()
        self.assertIn(b'Connection: close', body)
        self.assertNotIn(b'Proxy-Connection', body)


class HelpersTest(unittest.TestCase):
    def test_serve_addr_refuses_public(self):
        real, sp.tailscale_ips = sp.tailscale_ips, lambda: ['100.101.102.103', 'fd7a:115c:a1e0::5']
        try:
            for bad in ('0.0.0.0', '8.8.8.8', '192.168.1.5', '100.64.0.1'):  # the last: in the range, but not Tailscale's
                with self.assertRaises(ValueError):
                    sp.check_serve_addr(bad)
            for good in ('100.101.102.103', 'fd7a:115c:a1e0:0::5', '127.0.0.1'):
                sp.check_serve_addr(good)
        finally:
            sp.tailscale_ips = real

    def test_forced_matches_subdomains(self):
        sp.forced.clear()
        sp.forced.add('example.com')
        self.assertTrue(sp.is_forced('www.Example.com'))
        self.assertFalse(sp.is_forced('notexample.com'))

    def test_is_private(self):
        for ip in ('10.2.65.167', '172.16.0.1', '172.31.255.255', '192.168.1.1', 'fd7a:115c:a1e0::1', '::ffff:10.0.0.1'):
            self.assertTrue(sp.is_private(ip), ip)
        for ip in ('117.6.146.36', '172.32.0.1', '172.15.0.1', '8.8.8.8', '127.0.0.1', '100.64.0.1', '2606:4700::1111'):
            self.assertFalse(sp.is_private(ip), ip)

    def test_is_internal(self):
        for ip in ('10.1.2.3', '192.168.1.1', '127.0.0.1', '169.254.1.1', '0.0.0.0', '100.64.0.1', '::1', 'fe80::1',
                   'fd7a:115c:a1e0::1', '::ffff:10.1.2.3', '64:ff9b::192.168.1.1', '2002:c0a8:101::1'):
            self.assertTrue(sp.is_internal(ip), ip)
        for ip in ('8.8.8.8', '117.6.146.36', '2606:4700::1111', '64:ff9b::8.8.8.8'):
            self.assertFalse(sp.is_internal(ip), ip)

    def test_same_public_subnet_is_internal(self):
        real, sp.source_ip = sp.source_ip, lambda ip: ipaddress.ip_address('2606:4700:1:2::9' if ip.version == 6 else '8.8.4.4')
        try:
            for ip in ('2606:4700:1:2:aaaa::5', '2606:4700:1:2::9', '8.8.4.4'):
                self.assertTrue(sp.is_internal(ip), ip)
            for ip in ('2606:4700:1:3::5', '8.8.8.8'):
                self.assertFalse(sp.is_internal(ip), ip)
        finally:
            sp.source_ip = real

    def test_stays_inside(self):
        for host in ('nas', 'NAS.Local.', 'router.lan', 'x.internal', 'pc.home.arpa', 'localhost', '192.168.1.5', '::1', '100.64.0.1'):
            self.assertTrue(sp.stays_inside(host), host)
        for host in ('example.com', 'local.example.com', 'mylan.vn', '8.8.8.8'):
            self.assertFalse(sp.stays_inside(host), host)

    def test_parse_dns_reply(self):
        # a.b: CNAME to c.b (pointer-compressed names), then A 117.6.146.36 and A 1.2.3.4
        msg = bytes([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0,
                     1, ord('a'), 1, ord('b'), 0, 0, 1, 0, 1,
                     0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, ord('c'), 0xC0, 14,
                     0xC0, 33, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 117, 6, 146, 36,
                     0xC0, 33, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])
        self.assertEqual(sp.parse_a(msg), ['117.6.146.36', '1.2.3.4'])
        nxdomain = bytes([0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0, 1, ord('x'), 0, 0, 1, 0, 1])
        self.assertEqual(sp.parse_a(nxdomain), [])

    def test_hostport(self):
        self.assertEqual(sp.hostport('a.com:8443', 443), ('a.com', 8443))
        self.assertEqual(sp.hostport('a.com', 443), ('a.com', 443))
        self.assertEqual(sp.hostport('[::1]:443', 1), ('::1', 443))


if __name__ == '__main__':
    unittest.main()
