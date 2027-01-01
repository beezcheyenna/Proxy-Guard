#!/usr/bin/env python3
"""Exercise packaged HTTPS over loopback TLS/SOCKS in an isolated guest.

Full tests need CPython with OpenSSL 3.5+ and X25519MLKEM768 enabled.
For older guest TLS servers use PG_TEST_TLS_COMPAT_ONLY=1 to run only
the classical TLS 1.3, rejection and third-party compatibility matrix.
"""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import atexit
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import struct
import subprocess
import tempfile
from threading import Thread
import time
import warnings

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
assert all(not subprocess.check_output(['ip', fam, 'route', 'show', 'default']).strip() for fam in ('-4','-6'))
COMPAT_ONLY = os.getenv('PG_TEST_TLS_COMPAT_ONLY') == '1'
if not hasattr(ssl.SSLContext, '_msg_callback'):
    raise SystemExit('CPython ssl handshake message callbacks required to verify TLS groups')
if not COMPAT_ONLY and ssl.OPENSSL_VERSION_INFO < (3, 5):
    raise SystemExit(f'Full TLS tests need Python linked to OpenSSL 3.5+ with X25519MLKEM768 '
                     f'(found {ssl.OPENSSL_VERSION}). Use PG_TEST_TLS_COMPAT_ONLY=1 for partial coverage.')
if COMPAT_ONLY and any(os.getenv(key) == '1' for key in (
        'PG_TEST_TLS_TIMING_TRACE', 'PG_TEST_TLS_RESPONSE_HEADERS', 'PG_TEST_TLS_MATCHED_DIAL')):
    raise SystemExit('Timing tests need a hybrid-capable server and cannot run with PG_TEST_TLS_COMPAT_ONLY=1')
HYBRID = 'X25519MLKEM768'
GROUPS = {4588: HYBRID, 29: 'X25519', 23: 'prime256v1', 24: 'secp384r1',
          30: 'X448', 25: 'secp521r1', 256: 'ffdhe2048', 257: 'ffdhe3072', 258: 'ffdhe4096'}
BODY = 'ネットは広大だわ'.encode()
WORKER = r'''
package.path='/usr/lib/?.lua;'..package.path
local ext=require 'proxy-guard.extensions'
local worker=require 'proxy-guard.worker'
local core=require 'proxy-guard.core'
local json=require 'luci.jsonc'
local mode,port,timeout=arg[1],tonumber(arg[2]),tonumber(arg[3])
local config=core.config({socks_port=tostring(port),public_hb_timeout=tostring(timeout),timeout=tostring(timeout)})
if arg[5]=='wrong-host' then config.public_hb_url='https://wrong-host.test/' end
local trace
local clock
if arg[4]=='trace' then
    local open=io.open
    clock=function()
        local file=assert(open('/proc/uptime','r'))
        local value=tonumber((file:read('*l') or ''):match('^[%d%.]+'))
        file:close()
        return value
    end
    trace={timeout=config.public_hb_timeout,transfers={}}
    io.open=function(path,mode)
        if path=='/proc/sys/kernel/random/uuid' then
            local start=clock()
            local file,error=open(path,mode)
            if not file then return nil,error end
            return {
                read=function(_,length)
                    local value=file:read(length)
                    trace.nonce={started=start,completed=clock(),bytes=#(value or '')}
                    return value
                end,
                close=function() return file:close() end
            }
        end
        return open(path,mode)
    end
    local native=require 'proxy_guard_native'
    local execute=native.https_batch
    native.https_batch=function(urls,options)
        local started=clock()
        local responses=execute(urls,options)
        local response=responses[1]
        trace.transfers[#trace.transfers+1]={
            started=started,finished=clock(),returncode=response.rc,http_status=response.code,
            official=options.official,timeout_ms=options.timeout_ms,
            curl_request_ms=response.milliseconds,metrics=response.timings
        }
        if arg[6]=='late-normal' or arg[6]=='late-recheck' then
            -- Finish the transfer in time but deliver its result after
            -- the selected deadline, including non-default timeouts.
            os.execute(string.format('sleep %d',config.public_hb_timeout+1))
        end
        return responses
    end
    trace.entered=clock()
end
local result
if mode=='ordinary' then
    result=worker.https_probe(config,{url='https://web-one.test/'})
else
    local options={full=mode=='diagnostic'}
    if arg[6]=='late-recheck' or arg[6]=='expired-recheck' then
        options.timeout=timeout
        options.deadline=clock()+(arg[6]=='expired-recheck' and -0.1 or timeout)
    end
    result=ext.public_probe(config,options)
end
if trace then
    trace.returned=clock()
    print(json.stringify({probe_trace=trace,result=result}))
else
    print(json.stringify(result))
end
'''


def mark(observer, event, **details):
    if observer is not None:
        observer.append({'event': event, 'uptime': time.monotonic(), **details})


def client_hello(data):
    # Parse only group IDs from the loopback ClientHello. Do not retain key bytes.
    pos = 4 + 2 + 32
    pos += 1 + data[pos]  # legacy_session_id
    pos += 2 + struct.unpack_from('!H', data, pos)[0]  # cipher_suites
    pos += 1 + data[pos]  # legacy_compression_methods
    pos += 2  # extension vector length
    hello = {'groups': [], 'shares': []}
    while pos < len(data):
        kind, size = struct.unpack_from('!HH', data, pos)
        pos += 4
        end = pos + size
        if kind in (10, 51):  # supported_groups, key_share
            ids = hello['groups' if kind == 10 else 'shares']
            pos += 2
            while pos < end:
                group, = struct.unpack_from('!H', data, pos)
                ids.append(GROUPS.get(group, group))
                pos += 2
                if kind == 51:
                    pos += 2 + struct.unpack_from('!H', data, pos)[0]
            assert pos == end
        pos = end
    return hello


def server_hello(sock, direction, version, content_type, message_type, data):
    # RFC 8446 sections 4.1.3 and 4.2.8. The final ServerHello supplies
    # the negotiated group even when an earlier HelloRetryRequest was sent.
    if direction != 'write' or content_type != 22 or message_type != 2:
        return
    # Handshake header, legacy version, random, session ID, cipher suite,
    # compression and extension-vector length.
    offset = 4 + 2 + 32
    offset += 1 + data[offset] + 2 + 1 + 2
    while offset < len(data):
        kind, size = struct.unpack_from('!HH', data, offset)
        offset += 4
        if kind == 51 and size > 2:  # key_share with a public key
            group, = struct.unpack_from('!H', data, offset)
            sock.pg_group = GROUPS.get(group, group)
            return
        offset += size


class Service(ThreadingHTTPServer):
    daemon_threads = True

    def observe_hello(self, sock, direction, version, content_type, message_type, data):
        if direction == 'read' and content_type == 22 and message_type == 1:
            self.client_hellos.append(client_hello(data))
        else:
            server_hello(sock, direction, version, content_type, message_type, data)

    def get_request(self):
        raw, addr = self.socket.accept()
        raw.settimeout(5)
        observer = getattr(self, 'observer', None)
        self.attempts += 1
        mark(observer, 'tls_accept', peer_port=addr[1])
        try:
            secure = self.context.wrap_socket(raw, server_side=True)
            secure.pg_observer = observer
            group = getattr(secure, 'pg_group', None)
            self.established.append((secure.version(), group))
            mark(observer, 'tls_established', peer_port=addr[1], version=secure.version(), group=group)
            return secure, addr
        except OSError as error:
            mark(observer, 'tls_rejected', peer_port=addr[1], reason=getattr(error, 'reason', None))
            raw.close()
            raise


class Request(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        tls = self.connection.version()
        observer = self.connection.pg_observer
        nonce = self.headers.get('X-PGHB-Nonce')
        self.server.requests.append((tls, self.path, nonce))
        mark(observer, 'http_request', path=self.path, nonce_present=bool(nonce))
        if self.server.delay:
            time.sleep(self.server.delay)
        payload = self.server.payload
        try:
            self.send_response(self.server.code)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('X-PGHB-IP', '203.0.113.7')
            if self.server.report_tls:
                self.send_header('X-PGHB-TLS', tls if self.server.report_tls is True else self.server.report_tls)
            if nonce:
                self.send_header('X-PGHB-Nonce', nonce if self.server.echo_nonce else 'stale')
            self.end_headers()
            mark(observer, 'http_headers_sent')
            if self.server.body_delay:
                self.wfile.flush()
                time.sleep(self.server.body_delay)
            self.wfile.write(payload)
            mark(observer, 'http_body_sent', length=len(payload))
        except OSError:
            pass


class SOCKS(ThreadingTCPServer):
    daemon_threads = True


class Relay(BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(5)
        observer = getattr(self.server, 'observer', None)

        def exact(count):
            data = bytearray()
            while len(data) < count:
                chunk = client.recv(count - len(data))
                if not chunk:
                    raise EOFError
                data.extend(chunk)
            return bytes(data)

        try:
            version, count = exact(2)
            assert version == 5 and b'\0' in exact(count)
            client.sendall(b'\5\0')
            assert exact(4) == b'\5\1\0\3'
            host = exact(exact(1)[0]).decode()
            if host == 'cloudflare-dns.com':
                assert exact(2) == b'\x01\xbb'
                client.sendall(b'\x05\x04\x00\x01' + b'\0'*6)
                return
            mark(observer, 'socks_accept', peer_port=self.client_address[1])
            assert host in {'hb.pghb.app', 'web-one.test', 'wrong-host.test'} and struct.unpack('!H', exact(2))[0] == 443
            if self.server.connect_delay:
                time.sleep(self.server.connect_delay)
            with socket.create_connection(('127.0.0.1', self.server.target), timeout=5) as server:
                mark(observer, 'socks_connected', upstream_port=server.getsockname()[1])
                client.sendall(b'\5\0\0\1\x7f\0\0\1\0\0')
                while True:
                    ready, _, _ = select.select((client, server), (), (), self.server.idle_timeout)
                    if not ready:
                        return
                    for side in ready:
                        data = side.recv(16384)
                        if not data:
                            return
                        (server if side is client else client).sendall(data)
        except (OSError, EOFError):
            pass


def start(stack, server):
    stack.callback(server.server_close)
    Thread(target=server.serve_forever, kwargs={'poll_interval':0.05}, daemon=True).start()
    stack.callback(server.shutdown)
    return server


def wait_for_loopback():
    timeout = time.monotonic() + 90
    stable_since = None
    while time.monotonic() < timeout:
        links = json.loads(subprocess.check_output(['ip','-j','-4','address','show','dev','lo']))
        ready = any('UP' in link.get('flags',[]) and
                    any(address.get('local')=='127.0.0.1' for address in link.get('addr_info',[]))
                    for link in links)
        if not ready:
            stable_since = None
        elif stable_since is None:
            stable_since = time.monotonic()
        elif time.monotonic() - stable_since >= 20:
            return
        time.sleep(1)
    raise AssertionError('Router loopback did not remain configured for TLS testing')


def certificate(tmp):
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(tmp/'key'),
                    '-out',str(tmp/'crt'),'-days','1','-subj','/CN=hb.pghb.app','-addext',
                    'subjectAltName=DNS:hb.pghb.app,DNS:web-one.test'], check=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def direct_budget(tmp, socks_port, mode, limit, env, policy):
    nonce = secrets.token_hex(16) if mode == 'diagnostic' else None
    request = tmp / 'direct-request'
    request.write_text('Cache-Control: no-cache\n' + (f'X-PGHB-Nonce: {nonce}\n' if nonce else ''))
    headers, body = tmp / 'direct-headers', tmp / 'direct-body'
    path = '/f' if nonce else '/'
    result = {'policy': policy, 'timeout': limit, 'attempts': []}
    started = time.monotonic()
    # CLI timings are controls only. Use a single TLS 1.3 transfer per control.
    version = '1.3'
    remaining = limit
    headers.unlink(missing_ok=True)
    body.unlink(missing_ok=True)
    args = [
        '/usr/bin/curl', '-q', '--globoff', '--silent', '--show-error',
        '--proxy', f'socks5h://127.0.0.1:{socks_port}', '--noproxy', '', '--proto', '=https',
        '--tlsv'+version, '--tls-max', version, '--connect-timeout', str(limit),
        '--max-time', str(limit), '--retry', '0', '--max-filesize', '4096',
        '--output', str(body), '--write-out',
        'PG_METRICS %{http_code} %{time_total} %{time_connect} %{time_appconnect} %{time_starttransfer}',
        '--dump-header', str(headers), '--header', '@'+str(request), 'https://hb.pghb.app'+path,
    ]
    begin = time.monotonic()
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    forced_timeout = False
    try:
        bound = limit + 5 if policy == 'curl_cli' else max(.001, started + limit - time.monotonic())
        output, error = process.communicate(timeout=bound)
    except subprocess.TimeoutExpired:
        forced_timeout = True
        process.kill()
        output, error = process.communicate()
    ended = time.monotonic()
    header_text = headers.read_text(errors='replace') if headers.exists() else ''
    nonce_match = not nonce or f'x-pghb-nonce: {nonce}' in header_text.lower().splitlines()
    body_match = body.is_file() and body.read_bytes() == BODY
    result['attempts'].append({
        'tls': version, 'remaining': remaining,
        'started': begin, 'finished': ended, 'returncode': process.returncode,
        'driver_deadline': forced_timeout, 'curl_metrics': output.decode(errors='replace').strip(),
        'curl_error': error.decode(errors='replace').strip()[:260],
        'body_match': body_match, 'nonce_match': nonce_match,
    })
    result['ended'] = time.monotonic()
    result['started'] = started
    return result


def case(tmp, name, version, mode='official', trusted=True, code=200, payload=BODY,
         delay=0, body_delay=0, measure=False, report_tls=True, wrong_host=False,
         timing_case='', connect_delay=0, group=None, echo_nonce=True):
    with ExitStack() as stack:
        service = Service(('127.0.0.1',0), Request)
        service.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        service.client_hellos = []
        service.context._msg_callback = service.observe_hello
        if group:
            service.context.set_ecdh_curve(group)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            if version==ssl.TLSVersion.TLSv1_1:
                service.context.set_ciphers('DEFAULT:@SECLEVEL=0')
            service.context.minimum_version = version or ssl.TLSVersion.TLSv1_2
            service.context.maximum_version = version or ssl.TLSVersion.TLSv1_3
        service.context.load_cert_chain(tmp/'crt',tmp/'key')
        service.attempts, service.requests, service.report_tls = 0, [], report_tls
        service.established, service.echo_nonce = [], echo_nonce
        service.delay,service.body_delay,service.code,service.payload = delay,body_delay,code,payload
        start(stack,service)
        socks = SOCKS(('127.0.0.1',0),Relay)
        socks.target = service.server_address[1]
        socks.connect_delay = connect_delay
        limit=os.environ.get('PG_TEST_TLS_TIMEOUT','2')
        assert limit.isdecimal() and 1<=int(limit)<=15,limit
        # The relay must outlive the client deadline during idle responses.
        socks.idle_timeout=max(5,int(limit)+3)
        start(stack,socks)
        env = dict(os.environ)
        for key in ('CURL_CA_BUNDLE','SSL_CERT_FILE','SSL_CERT_DIR'):
            env.pop(key,None)
        if trusted:
            env['CURL_CA_BUNDLE'] = str(tmp/'crt')
        command = ['lua',str(tmp/'probe.lua'),mode,str(socks.server_address[1]),limit]
        command.extend(('trace', 'wrong-host' if wrong_host else '', timing_case))
        service.observer = socks.observer = []
        started=time.monotonic()
        p = subprocess.run(command, check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           text=True,timeout=max(14,2*int(limit)+4),env=env)
        parsed = json.loads(p.stdout)
        result = parsed['result']
        observed={'case':name,'result':result,'server_attempts':service.attempts,
                  'client_hellos':service.client_hellos[:],
                  'established':service.established[:], 'server_group':group, 'server_openssl':ssl.OPENSSL_VERSION,
                  'requests':service.requests[:],'deadline_seconds':limit,
                  'wall_ms':round(1000*(time.monotonic()-started)),
                  'started_uptime':started,'socks_port':socks.server_address[1],'added_socks_latency_seconds':connect_delay}
        observed['probe_trace'] = parsed['probe_trace']
        observed['wire'] = list(service.observer)
        if measure:
            observed['controls'] = []
            for policy in ('curl_cli', 'absolute_deadline'):
                service.observer = socks.observer = []
                control = direct_budget(tmp, socks.server_address[1], mode, float(limit), env, policy)
                control['wire'] = list(service.observer)
                observed['controls'].append(control)
        if result['rc']==7:
            diagnostics = subprocess.run(['ip','-o','-4','address','show','dev','lo'],
                                         capture_output=True,text=True,timeout=6)
            observed['loopback_at_error'] = diagnostics.stdout + diagnostics.stderr
        evidence=Path('/mnt/pg-evidence')
        if evidence.is_mount():
            with (evidence/'tls-results.jsonl').open('a') as file:file.write(json.dumps(observed)+'\n')
        if name != 'expired_recheck':
            transfers = observed['probe_trace']['transfers']
            assert len(transfers) == 1 and bool(transfers[0].get('official')) == (mode != 'ordinary'), observed
            assert observed['server_attempts'] == 1, observed
            assert sum(event['event']=='socks_accept' for event in observed['wire']) == 1, observed
        if observed['established'] and observed['established'][0][0] == 'TLSv1.3':
            # Both modes use the bundled OpenSSL defaults. A second ClientHello
            # on the same connection is expected for a group without an initial share.
            hellos = observed['client_hellos']
            assert hellos and hellos[0]['groups'][0] == HYBRID, observed
            assert hellos[0]['shares'] == [HYBRID, 'X25519'], observed
            assert 'secp384r1' in hellos[0]['groups'], observed
            selected = observed['established'][0][1]
            if selected in hellos[0]['shares']:
                assert len(hellos) == 1, observed
            else:
                assert len(hellos) == 2 and hellos[1]['shares'] == [selected], observed
        if mode != 'ordinary' and observed['requests']:
            # Unrestricted servers must select the hybrid group. Read the
            # final ServerHello, never the service's optional TLS header.
            assert observed['established'] == [('TLSv1.3', group or HYBRID)], observed
            assert len(observed['requests']) == 1, observed
            _, path, nonce = observed['requests'][0]
            if mode == 'diagnostic':
                assert path == '/f' and nonce, observed
            else:
                assert path == '/' and nonce is None, observed
        if mode != 'ordinary' and result['ok']:
            assert observed['requests'] and result['request_ms'] <= float(limit)*1000, observed
        if measure:
            assert result['rc'] in {0, 28}, observed
            assert observed['probe_trace']['transfers'] and observed['wire'], observed
            assert all(control['attempts'] for control in observed['controls']), observed
            if result['rc'] == 0:
                assert result['ok'] and result['code'] == 200, observed
                if mode == 'diagnostic':
                    assert result['nonce_verified'] and any(
                        path == '/f' and nonce for _, path, nonce in observed['requests']), observed
            print(f'TLS timing measured {name}, packaged libcurl {result["rc"]}; inspect tls-results.jsonl',
                  flush=True)
            return result
        print('TLS_RESULT '+json.dumps({key:value for key,value in observed.items()
                                         if key not in {'result','probe_trace','wire'}}),flush=True)
        if name.startswith('reject_'):
            # CURLE_SSL_CONNECT_ERROR, never a timeout or a rejected HTTP response.
            assert result['rc']==35 and result['code']==0 and not result.get('ok'), observed
            assert not observed['requests'] and not observed['established'], observed
            assert not result.get('received_http_status') and not result.get('nonce_verified'), observed
        elif name.startswith('ordinary_'):
            assert result['code']==200 and result['rc']==0 and len(observed['requests'])==1, observed
            expected = 'TLSv1.2' if version==ssl.TLSVersion.TLSv1_2 else 'TLSv1.3'
            expected_group = (group or HYBRID) if expected == 'TLSv1.3' else None
            assert observed['established']==[(expected, expected_group)], observed
        elif name.startswith('fallback_') or name in {
                'official13','diagnostic13','highest_common','no_tls_header','misleading_tls_header'}:
            assert result['ok'] and result['rc']==0 and result['code']==200, observed
            assert result['observed']=='203.0.113.7', observed
            assert result.get('tls_version') == ('1.3' if report_tls is True else None), observed
            if mode=='diagnostic':
                assert result['nonce_verified'], observed
        elif name in {'wrong_nonce','wrong_nonce_x25519'}:
            assert not result['ok'] and not result['nonce_verified'] and result['reason']=='nonce_mismatch', observed
        elif name in {'untrusted','wrong_hostname','untrusted_x25519','wrong_hostname_p256'}:
            assert not result['ok'] and result['rc']==60 and service.attempts==1 and not service.requests,observed
        elif name=='forbidden':
            assert not result['ok'] and result['code']==403 and service.attempts==1
        elif name=='wrong_body':
            assert not result['ok'] and result['reason']=='body_mismatch' and service.attempts==1
        elif name in {'timeout','timeout_p256'}:
            assert not result['ok'] and result['rc']==28 and observed['requests'], observed
            assert result['request_ms']>=float(limit)*1000-100,observed
        elif name=='response_started':
            assert result['rc']==28 and not result['ok'] and not result['nonce_verified'],observed
            assert result.get('received_http_status')==200 and service.requests[0][1]=='/f',observed
            assert service.attempts==1
        elif name=='tls12_timeout':
            assert result['rc']==28 and observed['requests'][0][0]=='TLSv1.2', observed
            assert result['milliseconds']>=float(limit)*1000-100,observed
        elif name in {'late_normal','late_recheck'}:
            actual=observed['probe_trace']['transfers']
            assert len(actual)==1 and actual[0]['returncode']==0 and actual[0]['http_status']==200,observed
            assert result.get('received_http_status')==200 and service.attempts==1,observed
            assert result['milliseconds']>float(limit)*1000,observed
            allowed=name=='late_normal'
            assert result['ok'] is allowed and result['nonce_verified'] is allowed,observed
            assert result['rc']==(0 if allowed else 28),observed
        elif name=='expired_recheck':
            assert result['rc']==28 and not result['ok'] and not result['nonce_verified'],observed
            assert service.attempts==0 and not observed['probe_trace']['transfers'],observed
        elif name.startswith('matched_'):
            assert service.attempts==1 and len(observed['probe_trace']['transfers'])==1,observed
            assert result['rc'] in {0,28},observed
            if result['rc']==0:
                assert result['ok'] and observed['established']==[('TLSv1.3', HYBRID)],observed
                if mode=='diagnostic':
                    assert result['nonce_verified'] and service.requests[0][1]=='/f',observed
        else:
            raise AssertionError(name)
        print(f'PASS {name}: HTTP {result["code"]}, curl {result["rc"]}, {service.attempts} TLS connection(s)',flush=True)
        return result


def record_guest_context(crt):
    evidence = Path('/mnt/pg-evidence')
    if not evidence.is_mount():
        return
    memory = next(line for line in Path('/proc/meminfo').read_text().splitlines()
                  if line.startswith('MemTotal:'))
    fingerprint = subprocess.check_output(
        ['openssl','x509','-in',str(crt),'-noout','-fingerprint','-sha256','-subject'], text=True)
    curl = subprocess.check_output(['/usr/bin/curl','-V'], text=True).splitlines()[0]
    context = {'guest_boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
               'kernel': os.uname().release, 'virtual_cpus': os.cpu_count(),
               'memory_kib': int(memory.split()[1]), 'certificate': fingerprint.splitlines(),
               'curl': curl, 'timeout_seconds': os.getenv('PG_TEST_TLS_TIMEOUT','2'),
               'started_uptime': time.monotonic(), 'stable_loopback_seconds': 20}
    path = evidence/'tls-guest-context.json'
    path.write_text(json.dumps(context,indent=2)+'\n')

    def finished():
        context['finished_uptime'] = time.monotonic()
        path.write_text(json.dumps(context,indent=2)+'\n')

    atexit.register(finished)


def check_observation(response):
    # An optional HTTP hint must never re-enable the old TLS fallback warning.
    path = Path('/var/run/proxy-guard/public-observation.json')
    backup = path.read_bytes() if path.exists() else None
    body = r'''
package.path='/usr/lib/?.lua;'..package.path
local json=require 'luci.jsonc'
local ext=require 'proxy-guard.extensions'
local response=json.parse(io.read('*a'))
assert(ext.tls_fallback_message==nil)
assert(ext.record_public({},'test-native-tls',response)==nil)
local file=assert(io.open('/var/run/proxy-guard/public-observation.json','r'))
local observed=json.parse(file:read('*a'))
file:close()
assert(observed.stamp=='test-native-tls' and observed.ok)
'''
    try:
        subprocess.run(['lua','-e',body],input=json.dumps(response),text=True,check=True,timeout=10)
    finally:
        if backup is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(backup)


with tempfile.TemporaryDirectory(prefix='pg-native-tls-') as path:
    tmp=Path(path)
    certificate(tmp)
    wait_for_loopback()
    if os.getenv('PG_TEST_TLS_STAGE_TRACE') == '1':
        record_guest_context(tmp/'crt')
    (tmp/'probe.lua').write_text(WORKER)
    v13,v12,v11 = ssl.TLSVersion.TLSv1_3,ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_1
    delayed_reply=float(os.environ.get('PG_TEST_TLS_TIMEOUT','2'))+1
    if os.getenv('PG_TEST_TLS_TIMING_TRACE')=='1':
        case(tmp, 'timing_diagnostic13', v13, 'diagnostic', measure=True)
        case(tmp, 'timing_official13', v13, measure=True)
        raise SystemExit(0)
    if os.getenv('PG_TEST_TLS_RESPONSE_HEADERS')=='1':
        case(tmp,'response_started',v13,'diagnostic',body_delay=delayed_reply)
        raise SystemExit(0)
    if os.getenv('PG_TEST_TLS_MATCHED_DIAL')=='1':
        case(tmp,'matched_official13',v13,connect_delay=1.05)
        case(tmp,'matched_diagnostic13',v13,'diagnostic',connect_delay=1.05)
        raise SystemExit(0)
    for label, version, group in (('tls12',v12,None), ('x25519',v13,'X25519'),
                                  ('p256',v13,'prime256v1'), ('p384',v13,'secp384r1')):
        outcome = 'reject' if version == v12 else 'fallback'
        for mode in ('official','diagnostic'):
            case(tmp,f'{outcome}_{mode}_{label}',version,mode,group=group)
        case(tmp,f'ordinary_{label}',version,'ordinary',group=group)
    case(tmp,'reject_no_common_group',v13,group='ffdhe4096')
    case(tmp,'wrong_nonce_x25519',v13,'diagnostic',group='X25519',echo_nonce=False)
    case(tmp,'untrusted_x25519',v13,group='X25519',trusted=False)
    case(tmp,'wrong_hostname_p256',v13,group='prime256v1',wrong_host=True)
    case(tmp,'timeout_p256',v13,group='prime256v1',delay=delayed_reply)
    case(tmp,'reject_official11',v11)
    case(tmp,'reject_ordinary11',v11,'ordinary')
    case(tmp,'tls12_timeout',v12,'ordinary',delay=delayed_reply)
    if COMPAT_ONLY:
        print('PARTIAL PASS: classical TLS 1.3, rejection and third-party tests. Hybrid tests NOT RUN.', flush=True)
        raise SystemExit(0)
    case(tmp,'highest_common',None)
    case(tmp,'ordinary_default',v13,'ordinary')
    case(tmp,'official13',v13)
    case(tmp,'diagnostic13',v13,'diagnostic')
    case(tmp,'no_tls_header',v13,report_tls=False)
    check_observation(case(tmp,'misleading_tls_header',v13,report_tls='TLSv1.2'))
    case(tmp,'wrong_nonce',v13,'diagnostic',echo_nonce=False)
    case(tmp,'untrusted',v13,trusted=False)
    case(tmp,'wrong_hostname',v13,wrong_host=True)
    case(tmp,'forbidden',v13,code=403)
    case(tmp,'wrong_body',v13,payload=BODY+b'\n')
    case(tmp,'timeout',v13,delay=delayed_reply)
    case(tmp,'response_started',v13,'diagnostic',body_delay=delayed_reply)
    case(tmp,'late_normal',v13,'diagnostic',timing_case='late-normal')
    case(tmp,'late_recheck',v13,'diagnostic',timing_case='late-recheck')
    case(tmp,'expired_recheck',v13,'diagnostic',timing_case='expired-recheck')
    print('PASS OpenSSL default key shares, official TLS 1.3 and third-party compatibility', flush=True)
