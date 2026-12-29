"""Smart proxy: try each site directly; if it is blocked, send it through a SOCKS5 server
on another machine in your tailnet.

Blocked machine (client):   python smartproxy.py --socks 100.x.y.z:1080
Unblocked machine (server): python smartproxy.py --serve 100.x.y.z:1080
Then set the Windows proxy to 127.0.0.1:8899.
"""
import argparse
import asyncio
import ipaddress
import pathlib
import random
import socket
import struct
import sys
import threading
import time
from urllib.parse import urlsplit

TIMEOUT = 4           # seconds to wait for a direct connect / TLS reply before calling it blocked
RETEST = 30 * 60      # try a learned-blocked site directly again after this many seconds
# packaged .exe: __file__ is a temp folder deleted on exit, so keep files next to the .exe
HERE = pathlib.Path(sys.executable if getattr(sys, 'frozen', False) else __file__).parent
LEARNED_FILE = HERE / 'learned.txt'   # found blocked automatically; retested every RETEST
FORCED_FILE = HERE / 'blocked.txt'    # added by hand; always via tailnet
DIRECT_FILE = HERE / 'direct.txt'     # added by hand; never leaves this network
blocked = {}          # host -> time it was last found blocked
forced = set()
direct = set()        # wins over forced
SOCKS = None          # (host, port) of the SOCKS5 server
# A VPN's DNS may answer with an internal IP that this VPN can't reach; the public answer often works.
rerouted = {}         # host -> (public IP, time it was found to work)
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')]
on_log = lambda line: print(line, flush=True)  # the GUI swaps this out
_save_lock = threading.Lock()


def log(msg):
    on_log(time.strftime('%H:%M:%S ') + msg)


def read_domains(path):
    if not path.exists():
        return []
    lines = (l.split('#', 1)[0].strip().lower().removeprefix('*.')
             for l in path.read_text(encoding='utf-8').splitlines())
    return [l for l in lines if l]


def load_lists():
    forced.update(read_domains(FORCED_FILE))
    direct.update(read_domains(DIRECT_FILE))
    now = time.time()  # loaded sites go via tailnet now and get retested after RETEST
    for host in read_domains(LEARNED_FILE):
        blocked.setdefault(host, now)


def save_learned():
    with _save_lock:
        LEARNED_FILE.write_text(''.join(h + '\n' for h in sorted(blocked)), encoding='utf-8')


def save_forced():
    with _save_lock:
        FORCED_FILE.write_text('# Domains that always go via tailnet (subdomains too), one per line.\n'
                               + ''.join(h + '\n' for h in sorted(forced)), encoding='utf-8')


def in_list(domains, host):
    parts = host.lower().rstrip('.').split('.')
    return any('.'.join(parts[i:]) in domains for i in range(len(parts)))


def is_forced(host):
    return in_list(forced, host)


def hostport(s, default):
    if ':' not in s:
        return s, default
    host, _, port = s.rpartition(':')
    return host.strip('[]'), int(port)


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()


async def open_direct(host, port):
    return await asyncio.wait_for(asyncio.open_connection(host, port), TIMEOUT)


async def open_socks(host, port):
    async def handshake():
        r, w = await asyncio.open_connection(*SOCKS)
        w.write(b'\x05\x01\x00')
        if await r.readexactly(2) != b'\x05\x00':
            raise OSError('SOCKS server refused')
        h = host.encode()  # send the name, so DNS is resolved on the unblocked side
        w.write(b'\x05\x01\x00\x03' + bytes([len(h)]) + h + struct.pack('>H', port))
        rep = await r.readexactly(4)
        if rep[1] != 0:
            w.close()
            raise OSError(f'SOCKS connect failed, code {rep[1]}')
        n = {1: 4, 4: 16}.get(rep[3]) or (await r.readexactly(1))[0]
        await r.readexactly(n + 2)
        return r, w
    return await asyncio.wait_for(handshake(), TIMEOUT * 2)


async def try_direct(host, port, first):
    r, w = await open_direct(host, port)
    if not first or first[0] != 0x16:
        # not TLS: only a failed connect counts; resending a plain request could submit it twice
        if first:
            w.write(first)
        return r, w, b''
    try:
        w.write(first)
        await w.drain()
        resp = await asyncio.wait_for(r.read(65536), TIMEOUT)
        if not resp or resp[0] not in (0x15, 0x16):  # a real TLS server answers with a TLS record
            raise OSError(f'bad TLS reply {resp[:12]!r}')
        return r, w, resp
    except BaseException:
        w.close()
        raise


def is_private(ip):
    ip = ipaddress.ip_address(ip)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in n for n in PRIVATE)


def is_internal(ip):
    """What --serve must not open for the tailnet: this machine, its LAN, other tailnet machines.
    shortcut: goes by address range; an internal network numbered with public IPs is not recognized"""
    ip = ipaddress.ip_address(ip)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not ip.is_global


async def open_served(host, port):
    """Connect for a tailnet client, to the very address that was checked (a name could resolve differently later)."""
    ips = [ip for ip in dict.fromkeys(await system_dns(host)) if not is_internal(ip)]
    if not ips:
        raise PermissionError('internal address')
    for i, ip in enumerate(ips):
        try:
            r, w = await asyncio.open_connection(ip, port)
        except OSError:
            if i == len(ips) - 1:
                raise
            continue
        if w.get_extra_info('sockname')[0] == w.get_extra_info('peername')[0]:
            w.close()
            raise PermissionError('this machine')  # its own public IP
        return r, w


def query_a(host, server='1.1.1.1', timeout=2):
    # shortcut: plain UDP to port 53; a network that blocks outside DNS defeats it, DoH would not
    qid = random.randrange(1, 65535)
    q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)  # recursion desired, 1 question
    q += b''.join(bytes([len(l)]) + l for l in host.rstrip('.').encode().split(b'.')) + b'\0'
    q += struct.pack('>HH', 1, 1)  # type A, class IN
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        m = s.recv(4096)
    if len(m) < 12 or struct.unpack('>H', m[:2])[0] != qid:
        raise OSError('bad DNS reply')
    return parse_a(m)


def parse_a(m):
    answers = struct.unpack('>H', m[6:8])[0]
    i = skip_name(m, 12) + 4  # the one question: name, type, class
    ips = []
    for _ in range(answers):
        i = skip_name(m, i)
        rtype, _, _, rlen = struct.unpack('>HHIH', m[i:i + 10])
        i += 10
        if rtype == 1 and rlen == 4:
            ips.append(socket.inet_ntoa(m[i:i + 4]))
        i += rlen
    return ips


def skip_name(m, i):
    while m[i]:
        if m[i] & 0xC0 == 0xC0:
            return i + 2  # compression pointer ends the name
        i += m[i] + 1
    return i + 1


async def system_dns(host):
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [i[4][0] for i in infos]


async def public_dns(host):
    return await asyncio.to_thread(query_a, host)


async def try_public_ip(host, port, first):
    """Direct failed: if this machine's DNS gave an internal IP, try the IP public DNS gives instead."""
    try:
        ipaddress.ip_address(host)
        return None  # an IP address has no DNS to second-guess
    except ValueError:
        pass
    try:
        mine = await system_dns(host)
        internal = [ip for ip in mine if is_private(ip)]
        if not internal:
            return None
        pub = next((ip for ip in await public_dns(host) if not is_private(ip) and ip not in mine), None)
        if pub is None:
            return None
        conn = await try_direct(pub, port, first)
        rerouted[host] = (pub, time.time())
        log(f'DNS {host}: {internal[0]} (local/VPN DNS) unreachable -> using {pub} (public DNS)')
        return conn
    except Exception:
        return None


async def pick(host, port, first):
    if in_list(direct, host):  # this network only; its name goes to no one else
        r, w = await open_direct(host, port)
        if first:
            w.write(first)
        return r, w, b''
    if not is_forced(host) and time.time() - blocked.get(host, 0) > RETEST:
        alt = rerouted.get(host)
        if alt and time.time() - alt[1] < RETEST:
            try:
                return await try_direct(alt[0], port, first)
            except Exception:
                rerouted.pop(host, None)
        try:
            conn = await try_direct(host, port, first)
            if blocked.pop(host, None):
                log(f'UNBLOCKED {host}')
                save_learned()
            return conn
        except Exception as e:
            conn = await try_public_ip(host, port, first)
            if conn:
                return conn
            new = host not in blocked
            blocked[host] = time.time()
            log(f'BLOCKED {host}:{port} ({e!r}) -> via tailnet')
            if new:
                save_learned()
    r, w = await open_socks(host, port)
    if first:
        w.write(first)
    return r, w, b''


def force_close(head):
    lines = [l for l in head.split(b'\r\n')
             if not l.lower().startswith((b'connection:', b'proxy-connection:', b'keep-alive:'))]
    lines.insert(1, b'Connection: close')  # one request per connection, so each one gets its own host check
    return b'\r\n'.join(lines)


async def handle(cr, cw):
    host = '?'
    try:
        head = await asyncio.wait_for(cr.readuntil(b'\r\n\r\n'), 30)
        method, target, _ = head.split(b'\r\n', 1)[0].decode('latin-1').split(' ', 2)
        if method == 'CONNECT':
            host, port = hostport(target, 443)
            cw.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await cw.drain()
            try:
                first = await asyncio.wait_for(cr.read(65536), TIMEOUT)
            except asyncio.TimeoutError:
                first = b''  # protocol where the server speaks first
        else:
            u = urlsplit(target)
            host, port = u.hostname, u.port or 80
            first = force_close(head)
        ur, uw, resp = await pick(host, port, first)
        if resp:
            cw.write(resp)
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
    except Exception as e:
        log(f'FAIL {host}: {e!r}')
    finally:
        cw.close()


async def socks_serve(cr, cw):
    try:
        n = (await cr.readexactly(2))[1]
        await cr.readexactly(n)
        cw.write(b'\x05\x00')
        _, cmd, _, atyp = await cr.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntoa(await cr.readexactly(4))
        elif atyp == 3:
            host = (await cr.readexactly((await cr.readexactly(1))[0])).decode()
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, await cr.readexactly(16))
        else:
            return
        port = struct.unpack('>H', await cr.readexactly(2))[0]
        if cmd != 1:
            cw.write(b'\x05\x07\x00\x01' + bytes(6))
            return
        try:
            ur, uw = await asyncio.wait_for(open_served(host, port), 10)
        except PermissionError as e:
            log(f'REFUSED {host}:{port}: {e}, not opened to the tailnet')
            cw.write(b'\x05\x02\x00\x01' + bytes(6))
            return
        except Exception:
            cw.write(b'\x05\x05\x00\x01' + bytes(6))
            return
        cw.write(b'\x05\x00\x00\x01' + bytes(6))
        log(f'via {host}:{port}')
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
    except Exception:
        pass
    finally:
        cw.close()


def check_serve_addr(host):
    # An open SOCKS server on a public IP gets abused within hours: only allow tailnet/loopback.
    ip = ipaddress.ip_address(host)
    ok = ip.is_loopback or ip in ipaddress.ip_network('100.64.0.0/10') \
        or ip in ipaddress.ip_network('fd7a:115c:a1e0::/48')
    if not ok:
        raise ValueError(f'SOCKS server must listen on this machine\'s Tailscale IP (100.x.y.z), not {host}')


async def start_client(socks, listen):
    global SOCKS
    SOCKS = socks
    load_lists()
    server = await asyncio.start_server(handle, *listen)
    log(f'proxy on {listen[0]}:{listen[1]}, fallback SOCKS5 {socks[0]}:{socks[1]}, '
        f'{len(forced)} forced + {len(blocked)} learned blocked domains')
    return server


async def start_socks_server(addr):
    check_serve_addr(addr[0])
    server = await asyncio.start_server(socks_serve, *addr)
    log(f'SOCKS5 server on {addr[0]}:{addr[1]}')
    return server


async def main():
    global FORCED_FILE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--socks', help='client mode: SOCKS5 server in tailnet, e.g. 100.101.102.103:1080')
    ap.add_argument('--listen', default='127.0.0.1:8899', help='client mode: local proxy address')
    ap.add_argument('--serve', help='server mode: listen on this Tailscale IP:port as SOCKS5')
    ap.add_argument('--blocked-file', default=str(FORCED_FILE),
                    help='domains that always go via tailnet, one per line')
    a = ap.parse_args()
    FORCED_FILE = pathlib.Path(a.blocked_file)

    try:
        if a.serve:
            server = await start_socks_server(hostport(a.serve, 1080))
        elif a.socks:
            server = await start_client(hostport(a.socks, 1080), hostport(a.listen, 8899))
        else:
            ap.error('give --socks (blocked machine) or --serve (unblocked machine)')
    except ValueError as e:
        ap.error(str(e))
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
