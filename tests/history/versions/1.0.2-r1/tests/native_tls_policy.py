#!/usr/bin/env python3
"""Exercise the packaged HTTPS probe using the router's curl and loopback TLS/SOCKS."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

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
STATE = Path('/var/run/proxy-guard')
BODY = 'ネットは広大だわ'.encode()
WORKER = r'''
package.path='/usr/lib/?.lua;'..package.path
local ext=require 'proxy-guard.extensions'
local worker=require 'proxy-guard.worker'
local core=require 'proxy-guard.core'
local json=require 'luci.jsonc'
local mode,port,timeout=arg[1],tonumber(arg[2]),tonumber(arg[3])
local config=core.config({socks_port=tostring(port),public_hb_timeout=tostring(timeout)})
if arg[6]=='wrong-host' then config.public_hb_url='https://wrong-host.test/' end
local trace
local clock
local captured
if arg[5]=='trace' then
    local open=io.open
    clock=function()
        local file=assert(open('/proc/uptime','r'))
        local value=tonumber((file:read('*l') or ''):match('^[%d%.]+'))
        file:close()
        return value
    end
    trace={timeout=config.public_hb_timeout,commands={}}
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
        if path:match('/public%-[a-z]+%-%d+%.request%.new$') then
            trace.request_file_open=clock()
        end
        return open(path,mode)
    end
    captured={}
    local execute=worker.command
    worker.command=function(command)
        local started=clock()
        local rc,output=execute(command)
        captured[#captured+1]={command=command,output=output,rc=rc,started=started,finished=clock()}
        if arg[7]=='late-normal' or arg[7]=='late-recheck' then os.execute('sleep 3') end
        return rc,output
    end
    trace.entered=clock()
end
local result
if mode=='ordinary' then
    result=worker.https_probe(config,{url='https://web-one.test/'},arg[4])
else
    local options={full=mode=='diagnostic'}
    if arg[7]=='late-recheck' or arg[7]=='expired-recheck' then
        options.timeout=timeout
        options.deadline=clock()+(arg[7]=='expired-recheck' and -0.1 or timeout)
    end
    result=ext.public_probe(config,options)
end
if trace then
    trace.returned=clock()
    for _,item in ipairs(captured) do
        local command,output=item.command,item.output
        local status,request_ms,timings=core.curl_result(output)
        trace.commands[#trace.commands+1]={
            started=item.started,finished=item.finished,returncode=item.rc,http_status=status,
            tls=command:match('%-%-tls%-max (1%.[2-3])'),
            max_time=tonumber(command:match('%-%-max%-time ([%d%.]+)')),
            timeout_wrapper_ms=tonumber(command:match('curl%-deadline%.uc (%d+)')),
            curl_request_ms=request_ms,metrics=timings,
            output_has_metrics=output:find('PG_METRICS ',1,true)~=nil
        }
    end
    print(json.stringify({probe_trace=trace,result=result}))
else
    print(json.stringify(result))
end
'''


def mark(observer, event, **details):
    if observer is not None:
        observer.append({'event': event, 'uptime': time.monotonic(), **details})


class Service(ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self):
        raw, addr = self.socket.accept()
        raw.settimeout(5)
        observer = getattr(self, 'observer', None)
        self.attempts += 1
        mark(observer, 'tls_accept', peer_port=addr[1])
        try:
            secure = self.context.wrap_socket(raw, server_side=True)
            secure.pg_observer = observer
            mark(observer, 'tls_established', peer_port=addr[1], version=secure.version())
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
                self.send_header('X-PGHB-TLS', tls)
            if nonce:
                self.send_header('X-PGHB-Nonce', nonce)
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
        mark(observer, 'socks_accept', peer_port=self.client_address[1])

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
            assert host in {'hb.pghb.app', 'web-one.test', 'wrong-host.test'} and struct.unpack('!H', exact(2))[0] == 443
            if self.server.connect_delay:
                time.sleep(self.server.connect_delay)
            with socket.create_connection(('127.0.0.1', self.server.target), timeout=5) as server:
                mark(observer, 'socks_connected', upstream_port=server.getsockname()[1])
                client.sendall(b'\5\0\0\1\x7f\0\0\1\0\0')
                while True:
                    ready, _, _ = select.select((client, server), (), (), 5)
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
    versions = ('1.2',) if policy == 'tls12_only' else ('1.3', '1.2')
    for index, version in enumerate(versions):
        remaining = limit if index == 0 else int((limit - (time.monotonic()-started))*100) / 100
        if remaining < .2:
            break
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
        wrapper = policy == 'native_wrapper' and remaining < 2
        if wrapper:
            args = ['ucode', '/usr/lib/proxy-guard/curl-deadline.uc',
                    str(round(remaining*1000)), 'curl', *args[1:]]
        begin = time.monotonic()
        process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        forced_timeout = False
        try:
            bound = limit + 5 if policy == 'native_wrapper' else max(.001, started + limit - time.monotonic())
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
            'tls': version, 'remaining': remaining, 'native_timeout_wrapper': wrapper,
            'started': begin, 'finished': ended, 'returncode': process.returncode,
            'driver_deadline': forced_timeout, 'curl_metrics': output.decode(errors='replace').strip(),
            'curl_error': error.decode(errors='replace').strip()[:260],
            'body_match': body_match, 'nonce_match': nonce_match,
        })
        if process.returncode != 35:
            break
    result['ended'] = time.monotonic()
    result['started'] = started
    return result


def case(tmp, name, version, mode='official', trusted=True, code=200, payload=BODY,
         delay=0, body_delay=0, measure=False, report_tls=True, wrong_host=False,
         timing_case='', connect_delay=0):
    with ExitStack() as stack:
        service = Service(('127.0.0.1',0), Request)
        service.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            if version==ssl.TLSVersion.TLSv1_1:
                service.context.set_ciphers('DEFAULT:@SECLEVEL=0')
            service.context.minimum_version = version or ssl.TLSVersion.TLSv1_2
            service.context.maximum_version = version or ssl.TLSVersion.TLSv1_3
        service.context.load_cert_chain(tmp/'crt',tmp/'key')
        service.attempts, service.requests, service.report_tls = 0, [], report_tls
        service.delay,service.body_delay,service.code,service.payload = delay,body_delay,code,payload
        start(stack,service)
        socks = SOCKS(('127.0.0.1',0),Relay)
        socks.target = service.server_address[1]
        socks.connect_delay = connect_delay
        start(stack,socks)
        env = dict(os.environ)
        for key in ('CURL_CA_BUNDLE','SSL_CERT_FILE','SSL_CERT_DIR'):
            env.pop(key,None)
        if trusted:
            env['CURL_CA_BUNDLE'] = str(tmp/'crt')
        limit=os.environ.get('PG_TEST_TLS_TIMEOUT','2')
        command = ['lua',str(tmp/'probe.lua'),mode,str(socks.server_address[1]),limit,str(tmp/'body')]
        trace_enabled = measure or wrong_host or bool(timing_case) or os.getenv('PG_TEST_TLS_STAGE_TRACE') == '1'
        if trace_enabled:
            command.extend(('trace', 'wrong-host' if wrong_host else '', timing_case))
            service.observer = socks.observer = []
        started=time.monotonic()
        p = subprocess.run(command, check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           text=True,timeout=14,env=env)
        parsed = json.loads(p.stdout)
        result = parsed['result'] if trace_enabled else parsed
        observed={'case':name,'result':result,'server_attempts':service.attempts,
                  'requests':service.requests[:],'deadline_seconds':limit,
                  'wall_ms':round(1000*(time.monotonic()-started)),
                  'started_uptime':started,'socks_port':socks.server_address[1],'added_socks_latency_seconds':connect_delay}
        if trace_enabled:
            observed['probe_trace'] = parsed['probe_trace']
            observed['wire'] = list(service.observer)
        if measure:
            observed['controls'] = []
            for policy in ('native_wrapper', 'absolute_deadline', 'tls12_only'):
                service.observer = socks.observer = []
                control = direct_budget(tmp, socks.server_address[1], mode, float(limit), env, policy)
                control['wire'] = list(service.observer)
                observed['controls'].append(control)
        if result['rc']==7:
            diagnostics = subprocess.run(['ip','-o','-4','address','show','dev','lo'],
                                         capture_output=True,text=True,timeout=6)
            observed['loopback_at_error'] = diagnostics.stdout + diagnostics.stderr
        if name in {'official12','diagnostic12'} and not result['ok']:
            command=['curl','-q','--silent','--show-error','--noproxy','',
                     '--socks5-hostname',f'127.0.0.1:{socks.server_address[1]}',
                     '--cacert',str(tmp/'crt'),'--tlsv1.3','--tls-max','1.3',
                     '--proto','=https','--max-time','4','https://hb.pghb.app/']
            direct=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=6)
            observed['direct_tls13']={'curl_code':direct.returncode,'stderr':direct.stderr}
        evidence=Path('/mnt/pg-evidence')
        if evidence.is_mount():
            with (evidence/'tls-results.jsonl').open('a') as file:file.write(json.dumps(observed)+'\n')
        if measure:
            assert observed['probe_trace']['commands'] and observed['wire'], observed
            assert all(control['attempts'] for control in observed['controls']), observed
            if result['rc'] == 0:
                assert result['ok'] and result['code'] == 200, observed
                if mode == 'diagnostic':
                    assert result['nonce_verified'] and any(
                        path == '/f' and nonce for _, path, nonce in observed['requests']), observed
            print(f'TLS timing measured {name}, packaged curl {result["rc"]}; inspect tls-results.jsonl',
                  flush=True)
            return result
        print('TLS_RESULT '+json.dumps({key:value for key,value in observed.items()
                                         if key not in {'result','probe_trace','wire'}}),flush=True)
        if name in {'official13','highest_common'}:
            assert result['ok'] and result['tls_version']=='1.3' and service.attempts==1,observed
            assert service.requests[0][0]=='TLSv1.3',observed
        elif name=='no_tls_header':
            assert result['ok'] and result.get('tls_version') is None and service.attempts==1,observed
            assert service.requests[0][0]=='TLSv1.2',observed
        elif name in {'official12','diagnostic12'}:
            assert result['ok'] and result['tls_version']=='1.2' and observed['server_attempts']==1,observed
            assert service.requests[0][0]=='TLSv1.2'
            if name=='diagnostic12':
                _, path, nonce=service.requests[0]
                assert path=='/f' and nonce and result['nonce_verified']
        elif name=='ordinary12':
            assert result['code']==200 and result['rc']==0 and service.attempts==1
        elif name=='ordinary13':
            assert result['code']==200 and result['rc']==0 and service.attempts==1
            assert service.requests[0][0]=='TLSv1.3'
        elif name in {'official11','ordinary11'}:
            assert result['code']==0 and result['rc']!=0 and not service.requests
            assert service.attempts==1
        elif name in {'untrusted','wrong_hostname'}:
            assert not result['ok'] and result['rc']==60 and service.attempts==1 and not service.requests,observed
        elif name=='forbidden':
            assert not result['ok'] and result['code']==403 and service.attempts==1
        elif name=='wrong_body':
            assert not result['ok'] and result['reason']=='body_mismatch' and service.attempts==1
        elif name=='timeout':
            assert not result['ok'] and result['rc']==28 and service.attempts==1
        elif name=='response_started':
            assert result['rc']==28 and not result['ok'] and not result['nonce_verified'],observed
            assert result.get('received_http_status')==200 and service.requests[0][1]=='/f',observed
            assert service.attempts==1
        elif name=='tls12_timeout':
            assert not result['ok'] and result['rc']==28 and service.attempts==1,observed
            assert result['request_ms']>=float(limit)*1000-100,observed
        elif name in {'late_normal','late_recheck'}:
            actual=observed['probe_trace']['commands']
            assert len(actual)==1 and actual[0]['returncode']==0 and actual[0]['http_status']==200,observed
            assert result.get('received_http_status')==200 and service.attempts==1,observed
            assert result['milliseconds']>float(limit)*1000,observed
            allowed=name=='late_normal'
            assert result['ok'] is allowed and result['nonce_verified'] is allowed,observed
            assert result['rc']==(0 if allowed else 28),observed
        elif name=='expired_recheck':
            assert result['rc']==28 and not result['ok'] and not result['nonce_verified'],observed
            assert service.attempts==0 and not observed['probe_trace']['commands'],observed
        elif name.startswith('matched_'):
            assert service.attempts==1 and len(observed['probe_trace']['commands'])==1,observed
            assert result['rc'] in {0,28},observed
            if result['rc']==0:
                assert result['ok'] and service.requests[0][0]=='TLSv1.2',observed
                if mode=='diagnostic':
                    assert result['nonce_verified'] and service.requests[0][1]=='/f',observed
        else:
            raise AssertionError(name)
        if mode!='ordinary' and result['ok']:
            assert result['request_ms']<=float(limit)*1000,observed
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
        case(tmp, 'timing_diagnostic12', v12, 'diagnostic', measure=True)
        case(tmp, 'timing_official12', v12, measure=True)
        raise SystemExit(0)
    if os.getenv('PG_TEST_TLS_RESPONSE_HEADERS')=='1':
        case(tmp,'response_started',v13,'diagnostic',body_delay=delayed_reply)
        raise SystemExit(0)
    if os.getenv('PG_TEST_TLS_MATCHED_DIAL')=='1':
        case(tmp,'matched_official12',v12,connect_delay=1.05)
        case(tmp,'matched_diagnostic12',v12,'diagnostic',connect_delay=1.05)
        raise SystemExit(0)
    fallback=case(tmp,'official12',v12)
    case(tmp,'highest_common',None)
    case(tmp,'official13',v13)
    case(tmp,'diagnostic12',v12,'diagnostic')
    case(tmp,'no_tls_header',v12,report_tls=False)
    case(tmp,'ordinary12',v12,'ordinary')
    case(tmp,'ordinary13',v13,'ordinary')
    case(tmp,'official11',v11)
    case(tmp,'ordinary11',v11,'ordinary')
    case(tmp,'untrusted',v13,trusted=False)
    case(tmp,'wrong_hostname',v13,wrong_host=True)
    case(tmp,'forbidden',v13,code=403)
    case(tmp,'wrong_body',v13,payload=BODY+b'\n')
    case(tmp,'timeout',v13,delay=delayed_reply)
    case(tmp,'tls12_timeout',v12,delay=delayed_reply)
    case(tmp,'response_started',v13,'diagnostic',body_delay=delayed_reply)
    case(tmp,'late_normal',v13,'diagnostic',timing_case='late-normal')
    case(tmp,'late_recheck',v13,'diagnostic',timing_case='late-recheck')
    case(tmp,'expired_recheck',v13,'diagnostic',timing_case='expired-recheck')
    observation = STATE/'public-observation.json'
    backup = observation.read_bytes() if observation.exists() else None
    try:
        body = r'''
package.path='/usr/lib/?.lua;'..package.path
local json=require 'luci.jsonc'
local ext=require 'proxy-guard.extensions'
local response=json.parse(io.read('*a'))
assert(ext.record_public({},'test-native-tls',response))
assert(not ext.record_public({},'test-native-tls',response))
assert(not ext.record_public({},'test-native-tls',{ok=false}))
assert(not ext.record_public({},'test-native-tls',response))
assert(not ext.record_public({},'test-native-tls',{tls_version='1.3'}))
assert(ext.record_public({},'test-native-tls',response))
assert(ext.tls_fallback_message:find('TLS 1.3',1,true))
'''
        subprocess.run(['lua','-e',body],input=json.dumps(fallback),text=True,check=True,timeout=10)
    finally:
        if backup is None:
            observation.unlink(missing_ok=True)
        else:
            observation.write_bytes(backup)
    print('PASS fallback logs once per transition and can warn again after TLS 1.3 returns',flush=True)
