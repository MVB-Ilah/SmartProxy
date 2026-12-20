import asyncio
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


async def bad_origin(r, w):
    """Block page server: answers a TLS hello with plain HTTP."""
    await r.read(65536)
    w.write(b'HTTP/1.1 403 Forbidden\r\n\r\n')
    await w.drain()
    w.close()


class SmartProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        sp.blocked.clear()
        sp.forced.clear()
        self.tmp = tempfile.TemporaryDirectory()
        sp.LEARNED_FILE = pathlib.Path(self.tmp.name, 'learned.txt')
        sp.FORCED_FILE = pathlib.Path(self.tmp.name, 'blocked.txt')
        self.servers = []
        self.origin_port = await self.start(origin)
        self.socks_port = await self.start(sp.socks_serve)
        sp.SOCKS = ('127.0.0.1', self.socks_port)
        self.proxy_port = await self.start(sp.handle)

    async def asyncTearDown(self):
        for s in self.servers:
            s.close()
        self.tmp.cleanup()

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

    async def test_block_page_reply_counts_as_blocked(self):
        port = await self.start(bad_origin)
        with self.assertRaises(OSError):
            await sp.try_direct('127.0.0.1', port, b'\x16hello')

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
        for bad in ('0.0.0.0', '8.8.8.8', '192.168.1.5'):
            with self.assertRaises(ValueError):
                sp.check_serve_addr(bad)
        sp.check_serve_addr('100.101.102.103')
        sp.check_serve_addr('127.0.0.1')

    def test_forced_matches_subdomains(self):
        sp.forced.clear()
        sp.forced.add('example.com')
        self.assertTrue(sp.is_forced('www.Example.com'))
        self.assertFalse(sp.is_forced('notexample.com'))

    def test_hostport(self):
        self.assertEqual(sp.hostport('a.com:8443', 443), ('a.com', 8443))
        self.assertEqual(sp.hostport('a.com', 443), ('a.com', 443))
        self.assertEqual(sp.hostport('[::1]:443', 1), ('::1', 443))


if __name__ == '__main__':
    unittest.main()
