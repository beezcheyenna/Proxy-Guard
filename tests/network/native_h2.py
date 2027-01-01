"""Offline SOCKS5h, ALPN and ECH integration for the packaged Lua module.
Compile ech_server.c with PG_TEST_H2, nghttp2 and OpenSSL. In addition to
native_ech.py's fixtures, ca.crt must trust web-one.test and exit.test.
"""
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
        assert exact(1)==b'\5' and b'\0' in exact(exact(1)[0])
        conn.sendall(b'\5\0')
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

with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)/'probe.lua'
    path.write_text(client)
    env=dict(os.environ,CURL_CA_BUNDLE=str(root/'ca.crt'))
    weburl='https://web-one.test/ping?x=1'
    ipurl='https://exit.test/ip'
    def run(case,mode='web',urls=(weburl,),again=False,limit=3000):
        with Relay(('127.0.0.1',0),Handler) as s:
            s.case=case
            s.wire,s.lookups,s.errors,s.requests=[],[],[],[]
            t=threading.Thread(target=s.serve_forever,args=(.02,),daemon=True)
            t.start()
            try:
                for i in range(2 if again else 1):
                    start=time.monotonic()
                    result=subprocess.run([lua,str(path),mode,str(s.server_address[1]),str(limit),*urls],
                                          capture_output=True,text=True,env=env,timeout=10)
                    elapsed=time.monotonic()-start
                    assert result.returncode==0,(case,result.stderr[-240:])
                    rows=[x.split() for x in result.stdout.splitlines()]
                    assert not s.errors and len(rows)==len(urls),(case,s.errors,rows)
                    if case in ('slow-peer','dns-stall'): assert elapsed<limit/1000+.32,(case,elapsed)
                    if i:assert len(s.lookups)==cold,(case,s.lookups)
                    cold=len(s.lookups)
            finally:
                s.shutdown()
                t.join()
            print(case,mode,rows,'queries',s.lookups,'wire',s.wire,'HTTP',[a[2] for a in s.requests],flush=True)
            assert not s.errors,(case,s.errors)
            if case=='dns-stall':
                assert len([x for x in s.wire if x[0]==resolver])==2
            else:
                assert sorted(s.lookups)==sorted({origin} if mode in ('basic','diagnostic') else
                     {ip,web} if case=='ip-timeout' else {ip} if mode=='ip' else
                     {u.split('/')[2].lower() for u in urls}),s.lookups
            if case in ('badcert','http503'):
                assert len(s.wire)==2 and s.wire[1][2]
            return rows

    yes=['0','204','accepted','-']
    no=['0','204','unavailable','-']
    positive=['0','200','accepted','ip']
    assert run('official','basic',again=True)==[['0','200','accepted','ok']]
    assert run('nonce','diagnostic')==[['0','200','accepted','ok']]
    assert run('site',again=True)==[yes]
    assert run('exit','ip',again=True)==[['0','200','accepted','match','primary']]
    assert run('batch',urls=(weburl,ipurl),again=True)==[yes,positive]
    assert run('deduplicate',urls=(weburl,'https://WEB-ONE.TEST/second'))==[yes,yes]
    assert run('mixed',urls=(weburl,ipurl),again=True)==[yes,['0','200','unavailable','ip']]
    assert run('negative',again=True)==[no]
    assert run('tls12')==[no]
    assert run('h1')==[yes]
    assert run('rotate')==[yes]
    assert run('reject')==[['0','204','fallback','-']]
    assert run('http503','ip')==[['0','503','accepted','unavailable','primary']]
    assert run('badcert','ip')==[['60','0','attempted','unavailable','primary']]
    assert run('dns-stall',urls=(weburl,ipurl),limit=1050)==[no,['0','200','unavailable','ip']]
    slow=run('slow-peer',urls=(weburl,ipurl),limit=1050)
    assert slow[0]==['0','204','fallback','-'] and slow[1][:3]==['28','0','attempted']
    assert run('ip-timeout','ip',limit=1050)==[['0','200','accepted','match','backup']]
    print('PASS ECH and HTTP/2 on all paths, HTTPS fallback, host isolation, cache, deadlines and errors')

