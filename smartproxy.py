"""Smart proxy: try each site directly; if it is blocked, send it through a SOCKS5 server
on another machine in your tailnet.

Blocked machine (client):   python smartproxy.py --socks 100.x.y.z:1080
Unblocked machine (server): python smartproxy.py --serve 100.x.y.z:1080
Then set the Windows proxy to 127.0.0.1:8899.
"""
import argparse
import asyncio
import ipaddress
import os
import pathlib
import re
import secrets
import shutil
import socket
import struct
import subprocess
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
DEVICES_FILE = HERE / 'devices.txt'   # --serve: tailnet IPs that may use this machine, one per line
PORTS_FILE = HERE / 'ports.txt'       # --serve: non-web ports opened again, one per line
blocked = {}          # host -> time it was last found blocked
forced = set()
direct = set()        # wins over forced
SOCKS = None          # (host, port) of the SOCKS5 server
# A VPN's DNS may answer with an internal IP that this VPN can't reach; the public answer often works.
rerouted = {}         # host -> (public IP, time it was found to work)
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')]
MAX_SERVED = 512      # --serve: connections at once, so one tailnet device can't use up this machine
HANDSHAKE = 30        # --serve: seconds a client gets to say where it wants to go
IDLE = 30 * 60        # --serve: a connection on which nothing moved for this many seconds is closed
served = refusing = 0
NO_HTTP_DETOUR = False  # client: never send unencrypted HTTP to the remote machine, which could read and change it
# Not used by websites, but by worms, spam and password guessing: this machine's address must not be lent for that.
RISKY_PORTS = {21, 22, 23, 25, 111, 135, 137, 138, 139, 389, 445, 465, 587, 636, 1433, 1521, 2049,
               2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 11211, 27017}
my_public_ips = set()   # --serve: this network's public IP (the home router answers on it too)
_my_ip = [None, 0.0]    # the last lookup of it (a task) and when; repeated every 10 minutes
told = set()            # --serve: refused devices already in the log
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


async def pipe(r, w, seen=lambda: None):
    try:
        while data := await r.read(65536):
            seen()
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()


async def relay(cr, cw, ur, uw):
    """Pipe both ways until both sides end, or nothing has moved for IDLE seconds."""
    last = time.monotonic()

    def seen():
        nonlocal last
        last = time.monotonic()
    both = asyncio.gather(pipe(cr, uw, seen), pipe(ur, cw, seen))
    while not (await asyncio.wait({both}, timeout=min(IDLE, 60)))[0]:
        if time.monotonic() - last >= IDLE:
            both.cancel()
            await asyncio.gather(both, return_exceptions=True)
            return


async def open_direct(host, port):
    return await asyncio.wait_for(asyncio.open_connection(host, port), TIMEOUT)


async def open_socks(host, port):
    async def handshake():
        r, w = await asyncio.open_connection(*SOCKS)
        w.write(b'\x05\x01\x00')
        auth = await r.readexactly(2)
        if auth == b'\x05\xff':
            w.close()
            raise OSError('the remote machine has not allowed this one yet: press "Cho phép" in SmartProxy there, '
                          'or add this machine\'s Tailscale IP to its devices.txt')
        if auth != b'\x05\x00':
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


def source_ip(ip):
    """This machine's address towards ip, or None without a route. Connecting a UDP socket sends nothing."""
    with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((str(ip), 9))
            return ipaddress.ip_address(s.getsockname()[0])
        except OSError:
            return None


def is_internal(ip):
    """What --serve must not open for the tailnet: this machine, its LAN, other tailnet machines.
    shortcut: goes by address range, this machine's own IPv6 subnet and the network's public IP; an internal network
    numbered with public IPv4 addresses is not recognized (a Tailscale ACL can block that)"""
    ip = ipaddress.ip_address(ip)
    if ip.version == 6:  # an IPv4 address carried in an IPv6 one: judge the IPv4 it leads to
        inner = ip.ipv4_mapped or ip.sixtofour
        if ip in ipaddress.ip_network('64:ff9b::/96'):  # NAT64
            inner = ipaddress.ip_address(ip.packed[12:])
        if inner:
            return is_internal(inner)
    if not ip.is_global or ip.is_multicast or str(ip) in my_public_ips:
        return True
    # devices at home have public IPv6 addresses: the same /64 (the size of an IPv6 LAN) = internal
    own = source_ip(ip)
    return own is not None and (own == ip or ip.version == 6 and own.packed[:8] == ip.packed[:8])


def stays_inside(host):
    """Sites that only exist on this network: detouring could not work, and would hand their name (or a plain-HTTP
    request with its cookies) to a machine elsewhere."""
    try:
        return is_internal(host)
    except ValueError:
        host = host.lower().rstrip('.')
        return '.' not in host or host.endswith(('.local', '.localhost', '.lan', '.internal', '.home.arpa'))


def device_allowed(ip):
    """Tailscale proves who is behind a tailnet IP, so the IP is enough. The file is read each time: no restart needed."""
    ip = ipaddress.ip_address(ip.split('%')[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if str(ip) in ('127.0.0.1', '::1') or str(ip) in read_domains(DEVICES_FILE):
        return True
    if ip not in told and len(told) < 100:
        told.add(ip)
        log(f'REFUSED device {ip}: not allowed yet. To allow it, add the line {ip} to {DEVICES_FILE}')
    return False


async def ask_my_ip():
    return await asyncio.to_thread(query_a, 'myip.opendns.com', '208.67.222.222')


async def look_up_my_ip(first):
    try:
        ips = set(await ask_my_ip())
    except Exception:
        ips = set()
    if ips and ips != my_public_ips:
        my_public_ips.clear()
        my_public_ips.update(ips)
        log(f'public IP of this network: {", ".join(sorted(ips))} (not opened to the tailnet)')
    elif not ips and first:
        log('could not find out the public IP of this network, so a router admin page on it is not blocked')


async def fresh_my_ip():
    if _my_ip[0] is None or time.monotonic() - _my_ip[1] > 600:
        _my_ip[:] = asyncio.ensure_future(look_up_my_ip(_my_ip[0] is None)), time.monotonic()
    await asyncio.shield(_my_ip[0])


async def open_served(host, port):
    """Connect for a tailnet client, to the very address that was checked (a name could resolve differently later)."""
    ips = [ip for ip in dict.fromkeys(await system_dns(host)) if not is_internal(ip)]
    if not ips:
        raise PermissionError('internal address')
    for i, ip in enumerate(ips):
        try:
            return await asyncio.open_connection(ip, port)
        except OSError:
            if i == len(ips) - 1:
                raise


def query_a(host, server='1.1.1.1', timeout=2):
    # shortcut: plain UDP to port 53; a network that blocks outside DNS defeats it, DoH would not
    qid = secrets.randbelow(65536)  # unguessable, or a forged reply could be slipped in
    q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)  # recursion desired, 1 question
    q += b''.join(bytes([len(l)]) + l for l in host.rstrip('.').encode().split(b'.')) + b'\0'
    q += struct.pack('>HH', 1, 1)  # type A, class IN
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, 53))  # only this server's replies are accepted
        s.send(q)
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


def is_plain_http(first):
    return re.match(rb'[A-Z]{3,12} ', first) is not None


async def pick(host, port, first):
    if in_list(direct, host) or stays_inside(host):  # this network only; its name goes to no one else
        r, w = await open_direct(host, port)
        if first:
            w.write(first)
        return r, w, b''
    keep_here = NO_HTTP_DETOUR and is_plain_http(first)
    if not is_forced(host) and (keep_here or time.time() - blocked.get(host, 0) > RETEST):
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
    if keep_here:
        raise OSError('unencrypted HTTP is not sent to the remote machine (--no-http-detour)')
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


async def socks_request(cr, cw):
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
        raise OSError('bad SOCKS address type')
    return cmd, host, struct.unpack('>H', await cr.readexactly(2))[0]


async def refuse(cr, cw):
    """Says "no" in a way the other side can explain. Kept apart from MAX_SERVED, so refused devices can't fill that up."""
    global refusing
    refusing += 1
    try:
        if refusing <= 32:
            await asyncio.wait_for(cr.readexactly(3), 2)
            cw.write(b'\x05\xff')
            await cw.drain()
    except Exception:
        pass
    finally:
        refusing -= 1
        cw.close()


async def socks_serve(cr, cw):
    global served
    try:
        allowed = device_allowed(cw.get_extra_info('peername')[0])
    except Exception:  # already gone, or devices.txt can't be read
        allowed = False
    if not allowed:
        return await refuse(cr, cw)
    served += 1
    uw = None
    try:
        if served > MAX_SERVED:
            if served == MAX_SERVED + 1:
                log(f'over {MAX_SERVED} connections at once, refusing new ones for now')
            return
        cmd, host, port = await asyncio.wait_for(socks_request(cr, cw), HANDSHAKE)
        if cmd != 1:
            cw.write(b'\x05\x07\x00\x01' + bytes(6))
            return
        if port in RISKY_PORTS and str(port) not in read_domains(PORTS_FILE):
            log(f'REFUSED {host}:{port}: not a web port (if you need it, add {port} to {PORTS_FILE})')
            cw.write(b'\x05\x02\x00\x01' + bytes(6))
            return
        await fresh_my_ip()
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
        await relay(cr, cw, ur, uw)
    except Exception:
        pass
    finally:
        served -= 1
        cw.close()
        if uw:
            uw.close()


def tailscale_ips():
    """This machine's own Tailscale IPs, from Tailscale itself; empty if it isn't installed or running."""
    if sys.platform == 'win32':  # full path: a bare name would also run a tailscale.exe planted in the current folder
        exe = os.path.join(os.environ.get('ProgramW6432', r'C:\Program Files'), 'Tailscale', 'tailscale.exe')
    else:
        exe = shutil.which('tailscale') or '/Applications/Tailscale.app/Contents/MacOS/Tailscale'
    try:
        return subprocess.run([exe, 'ip'], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return []


def check_serve_addr(host):
    # An open SOCKS server on a public IP gets abused within hours: only allow tailnet/loopback. Not by address range:
    # some Internet providers hand out 100.64.0.0/10 addresses too, and would open it to their other customers.
    ip = ipaddress.ip_address(host)
    if not ip.is_loopback and ip not in map(ipaddress.ip_address, tailscale_ips()):
        raise ValueError(f'SOCKS server must listen on this machine\'s Tailscale IP (see "tailscale ip"; is Tailscale on?), not {host}')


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
    log(f'SOCKS5 server on {addr[0]}:{addr[1]}, {len(read_domains(DEVICES_FILE))} devices allowed ({DEVICES_FILE})')
    await fresh_my_ip()
    return server


async def main():
    global FORCED_FILE, NO_HTTP_DETOUR
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--socks', help='client mode: SOCKS5 server in tailnet, e.g. 100.101.102.103:1080')
    ap.add_argument('--listen', default='127.0.0.1:8899', help='client mode: local proxy address')
    ap.add_argument('--serve', help='server mode: listen on this Tailscale IP:port as SOCKS5')
    ap.add_argument('--blocked-file', default=str(FORCED_FILE),
                    help='domains that always go via tailnet, one per line')
    ap.add_argument('--no-http-detour', action='store_true',
                    help='client mode: never send unencrypted HTTP pages to the remote machine')
    a = ap.parse_args()
    NO_HTTP_DETOUR = a.no_http_detour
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
