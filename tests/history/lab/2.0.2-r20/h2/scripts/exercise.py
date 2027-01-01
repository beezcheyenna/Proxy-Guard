"""Offline SOCKS5h, ALPN and ECH integration for the packaged Lua module.
Compile ech_server.c with PG_TEST_H2, nghttp2 and OpenSSL. In addition to
native_ech.py's fixtures, ca.crt must trust web-one.test and exit.test.
"""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import base64, os, socket, socketserver, struct, subprocess, tempfile, threading, time
from pathlib import Path
from native_ech import root, outer, echlist, reply, origin, public, resolver, body, lua

web, ip = 'web-one.test', 'exit.test'
def query(name):
    wire = b''.join(bytes([len(label)])+label.encode() for label in name.split('.'))
    return b'\0\0\1\0\0\1'+bytes(6)+wire+b'\0\0A\0\1'

def dns_answer(name, negative=False):
    q = query(name)[12:]
    header = b'\0\0\x81\x80\0\1'
    if negative:
        return header+bytes(6)+q
    cfg = echlist('live')
    rr = b'\0\1\0'+struct.pack('!HH',5,len(cfg))+cfg
    return header+b'\0\1'+bytes(4)+q+b'\xc0\x0c'+struct.pack('!HHIH',65,1,300,len(rr))+rr

client = r"""
package.loaded['proxy-guard.journal']={}
package.loaded['proxy-guard.api-auth']={}
package.loaded['luci.jsonc']={stringify=function()return '[]' end}
local net=require 'proxy-guard.native-net'
local core=require 'proxy-guard.core'
local worker=require 'proxy-guard.worker'
local mode=arg[1]
local c={socks_port=tonumber(arg[2]),timeout=tonumber(arg[3])/1000,exit_check=true,
  exit_provider='text',expected_exit4='203.0.113.7',exit_url='https://exit.test/ip',
  exit_fallback_url='https://web-one.test/backup'}
local out={}
if mode=='ip' then
  local r=worker.text_exit_probe(c)
  local verdict=core.exit_outcome(c,r)
  print(r.rc,r.code,r.ech,verdict,r.fallback and 'backup' or 'primary')
elseif mode=='basic' or mode=='diagnostic' then
  local nonce=mode=='diagnostic' and 'fixture123' or nil
  local r=net.https(c,{'https://hb.pghb.app/'..(nonce and 'f' or '')},nil,true,nonce)[1]
  local ok,why=require('proxy-guard.public-heartbeat').verify(r.rc,r.code,r.body,r.headers,nonce)
  print(r.rc,r.code,r.ech,ok and 'ok' or why)
else
  local urls={};for i=4,#arg do urls[#urls+1]=arg[i] end
  for _,r in ipairs(net.https(c,urls)) do
    print(r.rc,r.code,r.ech,r.body=='203.0.113.7' and 'ip' or '-')
  end
end
"""

class Relay(socketserver.ThreadingTCPServer):
    daemon_threads = True
    def handle_error(self, request, address):
        self.errors.append(address)
        super().handle_error(request,address)

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s, conn = self.server, self.request
        conn.settimeout(5)
        def exact(n):
            part=conn.recv(n,socket.MSG_WAITALL)
            assert len(part)==n
            return part
        assert exact(1)==b'\5' and b'\2' in exact(exact(1)[0])
        conn.sendall(b'\5\2')
        assert exact(1)==b'\1' and exact(exact(1)[0])==b'ech-user'
        assert exact(exact(1)[0])==b'testonly'
        conn.sendall(b'\1\0')
        assert exact(4)==b'\5\1\0\3'
        host=exact(exact(1)[0]).decode().lower()
        assert host in {web,ip,origin,resolver} and exact(2)==b'\1\xbb'
        conn.sendall(b'\5\0\0\1\x7f\0\0\1\0\0')
        name,encrypted=outer(conn)
        name=name.lower()
        assert name==(public if encrypted else host)
        s.wire.append((host,name,encrypted))
        case=s.case
        dns = host==resolver
        if dns and case=='dns-stall':
            time.sleep(.6)
            return
        if host==ip and case in ('slow-peer','ip-timeout'):
            time.sleep(1.35)
            return
        cert,key=host,'live.pem' if encrypted else '-'
        if host==web and case in ('rotate','reject','slow-peer') and encrypted:
            if case=='rotate':
                key='rotated.pem'
                if s.wire.count((host,public,True))==1:cert=public
            else:
                key='-';cert=public
        if not dns and case=='badcert':cert='unrelated.test'
        proto='h1' if not dns and case=='h1' else 'h2'
        tls='12' if not dns and case=='tls12' else '13'
        rd,wr=os.pipe()
        conn.setblocking(True)
        try:
            process=subprocess.Popen([str(root/'ech-server'),str(root/(cert+'.crt')),str(root/(cert+'.key')),
                str(root/key) if key!='-' else '-',tls,'/proc/self/fd/'+str(rd),proto],
                pass_fds=(rd,),stdin=conn,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        finally:
            os.close(rd)
        with os.fdopen(wr,'wb',buffering=0) as output, process:
            event=process.stdout.readline().decode().strip()
            request=process.stdout.readline().decode().strip()
            if request:
                assert event.startswith('TLSv1.'+tls[-1]+' '),event
                if encrypted: assert event.startswith('TLSv1.3 1 '+host+' '+public+' '),event
                method,path,transport,nonce=request.split()
                assert method=='GET' and transport==('HTTP/2' if proto=='h2' else 'HTTP/1.1'),request
                assert nonce==('nonce=1' if host==origin and path=='/f' else 'nonce=0')
                s.requests.append((host,path,transport))
                if dns:
                    assert not encrypted and path.startswith('/dns-query?dns=')
                    raw=base64.urlsafe_b64decode(path.split('=',1)[1]+'===')
                    target,=[h for h in (origin,ip,web) if raw==query(h)]
                    s.lookups.append(target)
                    data=dns_answer(target,case in ('negative','tls12') or (case=='mixed' and target==ip))
                    typ,code='application/dns-message',200
                else:
                    data=body if host==origin else b'203.0.113.7' if path in ('/ip','/backup') else b''
                    typ,code='text/plain',503 if case=='http503' else 200 if data else 204
                payload=reply(data,typ,code) if proto=='h1' else (str(code)+' '+typ+'\n').encode()+data
                output.write(payload)
                output.close()
            process.wait(7)
            if case=='badcert' and host==ip:
                # The client closes before sending application data. The TLS
                # server can observe that close while writing SETTINGS.
                assert not request and process.returncode in (0,2)
            else:
                assert process.returncode==0,(process.returncode,process.stderr.read()[-230:])

# Separate, disposable guest. Confirm warm cache, independent ports,
# negative expiry and short budgets using the installed package.
import statistics
from contextlib import contextmanager
live=Path('/var/run/proxy-guard')
@contextmanager
def service(kind):
    with Relay(('127.0.0.1',0),Handler) as s:
        s.case=kind
        s.wire,s.lookups,s.errors,s.requests=[],[],[],[]
        auth=live/('socks-h2qa-'+str(s.server_address[1])+'.json')
        auth.write_text('{"username":"ech-user","password":"testonly"}')
        auth.chmod(0o600)
        s.thread = threading.Thread(target=s.serve_forever,args=(.02,),daemon=True)
        s.thread.start()
        try:yield s
        finally:
            s.shutdown()
            s.thread.join()
            auth.unlink()
            assert not s.errors,s.errors

with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)/'client.lua'
    path.write_text(client.replace('local out={}',"c._socks_auth_file='/var/run/proxy-guard/socks-h2qa-'..arg[2]..'.json'"))
    env=dict(os.environ,CURL_CA_BUNDLE=str(root/'ca.crt'))
    def check(s,mode,expected,ms=2800):
        t=time.monotonic()
        r=subprocess.run([lua,str(path),mode,str(s.server_address[1]),str(ms),'https://web-one.test/check'],
                         env=env,timeout=6,capture_output=True,text=True)
        elapsed=round((time.monotonic()-t)*1000,2)
        assert r.returncode==0,(mode,r.returncode,r.stderr[-220:])
        row=r.stdout.split()
        assert row==expected,(mode,row,expected,s.errors)
        assert not s.errors and elapsed<ms+300,(mode,s.errors,elapsed)
        return elapsed
    good=['0','204','accepted','-']
    miss=['0','204','unavailable','-']
    outputs={'basic':['0','200','accepted','ok'],'diagnostic':['0','200','accepted','ok'],
             'web':good,'ip':['0','200','accepted','match','primary']}
    modes=list(outputs)
    times={k:[] for k in modes}
    with service('normal') as a,service('negative') as b:
        for j in range(30):
            for mode in modes:
                times[mode].append(check(a,mode,outputs[mode]))
            if j==0:check(b,'web',miss)
            time.sleep(.35)
        assert sorted(a.lookups)==sorted([origin,web,ip]),a.lookups
        assert len(a.requests)==123 and len(a.wire)==123 and all(r[2]=='HTTP/2' for r in a.requests)
        assert sum(w[2] for w in a.wire)==120
        assert len(b.lookups)==1
        b.case='normal'
        check(b,'web',good)
        assert b.lookups==[web,web]
        check(a,'web',good)
        assert len(a.lookups)==3
        print('PASS authenticated H2 120/120 ECH across four modes, 3 DoH; same name on another port isolated, expired negative retried')
        print('duration_ms cold median_warm max_warm including local Lua and fixture processes')
        for k,series in times.items():
            print(k,series[0],round(statistics.median(series[1:]),2),max(series[1:]))
    with service('negative') as s:
        check(s,'web',miss)
        s.case='normal'
        check(s,'web',miss)
        assert len(s.lookups)==1
        time.sleep(10.25)
        check(s,'web',good)
        assert len(s.lookups)==2
        print('PASS missing configuration reused before 10 s and refreshed after expiration')
    with service('normal') as s:
        check(s,'web',miss,270)
        assert not s.lookups
        check(s,'web',good)
        assert s.lookups==[web]
        print('PASS query skipped below 100 ms discovery budget; no cached false negative')
    files=list(live.glob('https-ech-v2-*'))
    assert 1<=len(files)<=64
    for p in files:
        assert p.stat().st_mode&0o777==0o600
        assert not any(x in p.read_bytes() for x in (b'ech-user',b'testonly',b'fixture123',b'web-one.test',b'exit.test',b'hb.pghb.app',b'https://'))
    print('PASS cache permissions, bounded entries and no plaintext names, credentials, URLs or nonce',len(files))
