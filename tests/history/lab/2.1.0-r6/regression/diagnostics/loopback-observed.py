#!/usr/bin/env python3
"""Run a built Lua 5.1 module against an in-process SOCKS/TLS/UDP fixture.

The relay never resolves or connects to an upstream. An optional test build
with PG_NET_RUNTIME set to a private directory can also exercise private JSON
authentication by setting PG_TEST_NET_RUNTIME to the same directory.
The TLS server needs Python linked against OpenSSL 3.5+ with X25519MLKEM768.
"""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import warnings

ROOT = Path(__file__).resolve().parents[1]
BODY = 'ネットは広大だわ'.encode()
PRELUDE = r'''
package.loaded['proxy-guard.journal']={}
package.loaded['proxy-guard.api-auth']={}
package.loaded['luci.jsonc']={stringify=function()return '[]' end}
local n=require 'proxy_guard_native'
local w=require 'proxy-guard.worker'
local ext=require 'proxy-guard.extensions'
local net=require 'proxy-guard.native-net'
local udp=require 'proxy-guard.udp'
local c={socks_port=tonumber(os.getenv('TEST_PORT')),timeout=1,
    _socks_auth_file=os.getenv('TEST_AUTH'),udp_timeout=1,
    udp_server='203.0.113.53',udp_port=53,udp_query='ok.test',
    public_hb_timeout=1,public_hb_url='https://one.test/',public_diag_url='https://one.test/f'}
local function request(path,timeout)
    return net.https(c,{'https://one.test/'..path},timeout)[1]
end
'''


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        self.errors.append(client_address)
        super().handle_error(request, client_address)


class Relay(socketserver.BaseRequestHandler):
    def exact(self, size):
        data = b''
        while len(data) < size:
            part = self.request.recv(size - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def handle(self):
        s = self.server
        self.request.settimeout(3)
        self.mode = s.mode
        if self.mode.startswith('retry-'):
            # The first relay can outlive this Lua invocation.
            self.retry_response_sent = s.retry_response_sent
        s.accepts += 1
        try:
            version, count = self.exact(2)
            assert version == 5
            methods = self.exact(count)
            if self.mode.startswith('retry-') and s.accepts == s.retry_at:
                if self.mode == 'retry-denied':
                    self.request.sendall(b'\5\xff')
                    self.retry_response_sent.set()
                elif self.mode == 'retry-partial':
                    self.request.sendall(b'\5')
                    self.request.shutdown(socket.SHUT_WR)
                    self.retry_response_sent.set()
                elif self.mode == 'retry-port':
                    self.request.sendall(b'\5\0')
                    assert self.exact(10) == b'\5\3\0\1' + bytes(6)
                    self.request.sendall(b'\5\0\0\1' + bytes(4))
                    self.request.recv(1)
                elif self.mode == 'retry-stall':
                    self.request.recv(1)
                else:
                    assert self.mode == 'retry-eof'
                return
            if self.mode in ('auth', 'reject'):
                assert 2 in methods and set(methods) <= {0, 2}
                self.request.sendall(b'\5\2')
                version, length = self.exact(2)
                assert version == 1 and self.exact(length) == b'tester'
                assert self.exact(self.exact(1)[0]) == b'a:b"c'
                s.authentications += 1
                self.request.sendall(b'\1\1' if self.mode == 'reject' else b'\1\0')
                if self.mode == 'reject':
                    return
            elif self.mode == 'stall':
                time.sleep(1.2)
                return
            else:
                assert methods == b'\0'
                self.request.sendall(b'\5\0')
            command = self.exact(4)
            if command == b'\5\3\0\1':
                assert self.exact(6) == bytes(6)
                self.udp()
            else:
                assert command == b'\5\1\0\3'
                host = self.exact(self.exact(1)[0])
                if host == b'cloudflare-dns.com':
                    assert self.exact(2) == struct.pack('!H', 443)
                    s.doh += 1
                    self.request.sendall(b'\5\4\0\1'+bytes(6))
                    return
                assert host in (b'one.test', b'two.test', b'auth.test', b'wrong.test')
                assert self.exact(2) == struct.pack('!H', 443)
                self.request.sendall(b'\5\0\0\1\x7f\0\0\1\0\0')
                with s.context.wrap_socket(self.request, server_side=True) as conn:
                    self.https(conn)
        except (BrokenPipeError, ConnectionResetError, EOFError, ssl.SSLError):
            pass

    def https(self, conn):
        s = self.server
        data = b''
        while b'\r\n\r\n' not in data:
            part = conn.recv(1024)
            if not part:
                return
            data += part
            assert len(data) < 8192
        method, raw_path, _ = data.split(b'\r\n')[0].split()
        assert method == b'GET'
        path = raw_path.decode()
        s.requests.append(path)
        headers = {k.lower(): v.strip() for k, v in
                   (line.split(b':', 1) for line in data.split(b'\r\n')[1:] if line)}
        nonce = headers.get(b'x-pghb-nonce')
        if path in ('/', '/f', '/stale', '/forbidden', '/late'):
            assert headers[b'cache-control'] == b'no-cache'
            assert bool(nonce) == (path != '/')
        if path in ('/slow', '/fast'):
            s.parallel.wait(timeout=.8)
            if path == '/slow':
                time.sleep(.08)
        elif path == '/timeout':
            time.sleep(.55)
        status = 403 if path == '/forbidden' else 301 if path == '/redirect' else 200
        payload = b'x'*4097 if path in ('/large', '/chunked', '/forbidden') else BODY
        if path in ('/slow', '/fast'):
            payload = path.encode()
        headers = [f'HTTP/1.1 {status} Reply'.encode(), b'Connection: close',
                   b'X-PGHB-IP: 203.0.113.7', b'X-PGHB-TLS: ' + conn.version().encode()]
        if nonce:
            headers.append(b'X-PGHB-Nonce: ' + (b'stale' if path == '/stale' else nonce))
        if path == '/headers':
            headers.append(b'X-Huge: ' + b'x'*32768)
        if path == '/redirect':
            headers.append(b'Location: https://one.test/never')
        if path == '/chunked':
            headers.append(b'Transfer-Encoding: chunked')
            payload = b'1001\r\n' + payload + b'\r\n0\r\n\r\n'
        else:
            headers.append(b'Content-Length: ' + str(len(payload)).encode())
        conn.sendall(b'\r\n'.join(headers) + b'\r\n\r\n')
        if path == '/late':
            time.sleep(.6)
        conn.sendall(payload)

    def udp(self):
        if self.mode == 'nonlocal':
            self.request.sendall(b'\5\0\0\1\xc0\0\2\1\0\x35')
            return
        ipv6 = self.mode == 'ipv6'
        with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind(('::1' if ipv6 else '127.0.0.1', 0))
            relay.settimeout(2)
            addr = b'\4'+bytes(16) if ipv6 else b'\1'+bytes(4)
            self.request.sendall(b'\5\0\0' + addr + struct.pack('!H', relay.getsockname()[1]))
            packet, source = relay.recvfrom(4096)
            assert packet[:10] == b'\0\0\0\1\xcb\0\x71\x35\0\x35'
            assert packet[12:22] == b'\1\0\0\1'+bytes(6)
            name = packet[23:23+packet[22]].decode()
            rows = self.server.udp_seen[name]
            rows.append((packet[10:12], relay.getsockname()[1], time.monotonic()))
            if name == 'lost' or (name == 'retry' and len(rows) == 1) or (name == 'late' and len(rows) == 2):
                self.request.recv(1)
                return
            if name == 'late' or self.mode.startswith('retry-'):
                time.sleep(.65)
                # Do not race the fixture's own retry handler under CPU load.
                if self.mode in ('retry-denied', 'retry-partial'):
                    assert self.retry_response_sent.wait(.25)
            answer = bytearray(packet)
            answer[12:14] = b'\x81\x80'
            if name == 'wrong':
                answer[10] ^= 1
            elif name == 'envelope':
                answer[9] ^= 1
            elif name == 'oversized':
                answer.extend(bytes(4096))
            relay.sendto(answer, source)


def tls_context(tmp, version=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if version is not None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            if version == ssl.TLSVersion.TLSv1_1:
                ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
            ctx.minimum_version = ctx.maximum_version = version
    ctx.load_cert_chain(tmp/'cert', tmp/'key')
    return ctx


def run(tmp, server):
    server.doh = 0
    port = str(server.server_address[1])
    env = dict(os.environ, TEST_PORT=port, CURL_CA_BUNDLE=str(tmp/'cert'),
               LUA_PATH=str(ROOT/'package/root/usr/lib/?.lua')+';;',
               NO_PROXY='*', no_proxy='*', HTTPS_PROXY='http://127.0.0.1:1',
               ALL_PROXY='http://127.0.0.1:1')
    env.pop('TEST_AUTH', None)

    def lua(source, mode='ordinary'):
        server.mode = mode
        if mode.startswith('retry-'):
            server.retry_response_sent = threading.Event()
        subprocess.run([env.get('LUA', 'lua5.1'), '-'], input=PRELUDE+source, text=True,
                       env=env, timeout=20, check=True)
        assert not server.errors, server.errors

    lua(r'''
assert(udp.available())
local id='\0\0'
local prefix=id..'\129\128\0\1\0\0\0\0\0\0'
local q='\7example\3com\0\0\1\0\1'
assert(udp.valid_dns(prefix..'\192\18\0\1\0\1'..q,id,'example.com'))
assert(not udp.valid_dns(prefix..'\11example.com\0\0\1\0\1',id,'example.com'))
assert(not udp.valid_dns(prefix..'\192\12\0\1\0\1',id,'example.com'))
assert(udp.valid_dns(prefix..string.rep('\1X',127)..'\0\0\1\0\1',id,string.rep('x.',126)..'x'))
for _,name in ipairs({'ok','retry','late','wrong','envelope','oversized','lost','recovered'}) do
    c.udp_query=name..'.TeST'
    local r,stats=n.udp_probe(c)
    print('OBSERVE', name, r.code, tostring(r.timed_out), r.milliseconds, r.attempts, stats.associations)
    local attempts=(name=='retry' or name=='late' or name=='lost') and 2 or 1
    local expected=({wrong='dns_response',envelope='udp_envelope',oversized='udp_reply',lost='udp_reply'})[name] or 'passed'
    assert(r.code==expected and r.ok==(expected=='passed'),name..' stage='..r.code)
    assert(r.attempts==attempts and stats.associations==attempts)
    assert((r.timed_out==true)==(name=='lost') and r.milliseconds<1250)
    if attempts==2 then assert(stats.timeouts[1]>0 and stats.timeouts[1]<=500) end
    if name=='lost' then assert(r.milliseconds>=950) end
end
''')
    for name in ('retry', 'late', 'lost'):
        a, b = server.udp_seen[name]
        assert a[0] == b[0] and a[1] != b[1] and .35 < b[2]-a[2] < .8
if __name__ == '__main__':
    if not ssl.OPENSSL_VERSION.startswith('OpenSSL ') or ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise SystemExit('Use Python linked to OpenSSL 3.5+ with X25519MLKEM768 enabled '
                         f'for the loopback TLS server (found {ssl.OPENSSL_VERSION}).')
    with tempfile.TemporaryDirectory(prefix='pg-network-') as directory, Server(('127.0.0.1', 0), Relay) as server:
        tmp = Path(directory)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-keyout',str(tmp/'key'),'-out',str(tmp/'cert'),'-subj','/CN=one.test',
                        '-addext','subjectAltName=DNS:one.test,DNS:two.test,DNS:auth.test'],
                       check=True, capture_output=True)
        server.context = tls_context(tmp)
        server.errors, server.requests, server.authentications, server.accepts = [], [], 0, 0
        server.udp_seen, server.parallel = collections.defaultdict(list), threading.Barrier(2)
        threading.Thread(target=server.serve_forever, daemon=True, kwargs={'poll_interval':.05}).start()
        try:
            failed=0
            for i in range(12):
                print('ROUND',i,flush=True)
                server.udp_seen.clear()
                try:run(tmp,server)
                except (AssertionError,subprocess.CalledProcessError) as exc:
                    failed+=1
                    print('FAILED',i,repr(exc),flush=True)
            assert not failed,failed
        finally:
            server.shutdown()
