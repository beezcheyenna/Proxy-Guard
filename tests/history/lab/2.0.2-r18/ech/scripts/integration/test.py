"""Offline ECH acceptance, key rotation, downgrade boundaries and wire names.
Run only with an isolated test runtime; the fixture server never opens a socket.
"""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import base64, os, re, socket, struct, subprocess, tempfile, threading, time

root=Path(os.environ["PG_ECH_FIXTURES"]).resolve()
lua=os.environ.get("LUA","lua")
origin="hb.pghb.app"
resolver="cloudflare-dns.com"
public="cloudflare-ech.com"
qname=b"\x02hb\x04pghb\x03app\0\0A\0\1"
query=b"\0\0\1\0\0\1"+b"\0"*6+qname
url="/dns-query?dns="+base64.urlsafe_b64encode(query).rstrip(b"=").decode()
body="ネットは広大だわ".encode()
plain=(origin,origin,False)
dns=(resolver,resolver,False)
encrypted=(origin,public,True)
def echlist(which):
    return base64.b64decode((root/(which+".pem")).read_bytes().split(b"-----BEGIN ECHCONFIG-----")[1].split(b"-----END")[0])

def answer(which):
    header=b"\0\0\x81\x80\0\1"
    if which in ("empty","tls12-plain","badcert-plain"):
        return header+b"\0"*6+qname
    cfg=echlist("live")
    if which=="invalid": cfg=b"\0\4\0\0\0\0"
    data=b"\0\1\0"+struct.pack("!HH",5,len(cfg))+cfg
    msg=header+b"\0\1"+b"\0"*4+qname+b"\xc0\x0c"+struct.pack("!HHIH",65,1,1 if which=="ttl" else 300,len(data))+data
    if which=="short":return msg[:-2]
    if which=="mismatch":return msg.replace(b"pghb",b"test")
    return msg

def reply(content,typ="text/plain",code=200,extra=b""):
    return (f"HTTP/1.1 {code} Test\r\nContent-Type: {typ}\r\nContent-Length: {len(content)}\r\nConnection: close\r\n".encode()
            +extra+b"\r\n"+content)

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
probe=r"""
local ext=require 'proxy-guard.extensions'
local c=require('proxy-guard.core').config({socks_port=arg[2],public_hb_timeout='3'})
c._socks_auth_file='/var/run/proxy-guard/socks-echqa-'..arg[2]..'.json'
local full=arg[1]=='diag'
local r=ext.public_probe(c,{full=full,timeout=tonumber(arg[3])/1000})
if r.ok then
 assert(r.observed=='203.0.113.7')
 if full then assert(r.nonce_verified==true) end
end
print(r.rc,r.code,r.ech or '-',r.ok and 'ok' or r.reason)
"""
def outer(client):
    # Read just the record header and extension metadata; leave it for the TLS server.
    for _ in range(150):
        frame=client.recv(16384,socket.MSG_PEEK)
        if len(frame)>=5 and len(frame)>=int.from_bytes(frame[3:5],"big")+5:break
        time.sleep(.002)
    assert frame[0]==22 and frame[5]==1
    u=lambda i:int.from_bytes(frame[i:i+2],"big")
    pos=43+frame[43]+1
    pos+=2+u(pos)
    pos+=frame[pos]+1
    end=pos+2+u(pos);pos+=2
    exts={}
    while pos<end:
        t,n=u(pos),u(pos+2);pos+=4
        exts[t]=frame[pos:pos+n];pos+=n
    assert end==pos and end<=len(frame)
    return exts[0][5:].decode(),0xfe0d in exts

with tempfile.TemporaryDirectory() as tmp:
    folder=Path(tmp)
    (folder/"client.lua").write_text(probe)
    def run(case, expected, status, result="ok",kind="official",again=False,timeout=2600):
        with socket.socket() as s:
            s.bind(("127.0.0.1",0));s.listen(5);s.settimeout(.12)
            port=s.getsockname()[1]
            auth=Path('/var/run/proxy-guard')/('socks-echqa-'+str(port)+'.json')
            with auth.open('x') as a:a.write('{"username":"ech-user","password":"testonly"}')
            auth.chmod(0o600)
            env=dict(os.environ,CURL_CA_BUNDLE=str(root/"trust.crt"))
            wires=[];events=[];errors=[];requests=[]
            done=threading.Event()
            def accept():
                while not done.is_set():
                    try: client,_=s.accept()
                    except socket.timeout:continue
                    with client:
                        try:
                            def exact(n):
                                b=client.recv(n,socket.MSG_WAITALL)
                                assert len(b)==n
                                return b
                            client.settimeout(4)
                            assert exact(1)==b"\5" and b"\2" in exact(exact(1)[0])
                            client.sendall(b"\5\2")
                            assert exact(1)==b"\1" and exact(exact(1)[0])==b"ech-user"
                            assert exact(exact(1)[0])==b"testonly"
                            client.sendall(b"\1\0")
                            assert exact(4)==b"\5\1\0\3"
                            host=exact(exact(1)[0]).decode()
                            assert host in (origin,resolver) and exact(2)==b"\1\xbb"
                            if host==resolver and case=="offline":
                                wires.append((resolver,"offline",False))
                                client.sendall(b"\5\4\0\1"+b"\0"*6);continue
                            client.sendall(b"\5\0\0\1\x7f\0\0\1\0\0")
                            name,ech=outer(client)
                            wires.append((host,name,ech))
                            cert=host;key="-";tls="13"
                            if host==resolver:
                                if case=="slow":time.sleep(.37);continue
                                if case=="dns-cert":cert="unrelated.test"
                                payload=reply(answer(case),"text/html" if case=="wrong-type" else "application/dns-message",extra=b"Age: 310\r\n" if case=="aged" else b"")
                            else:
                                if case=="drop":continue
                                if case=="stall":time.sleep(.65);continue
                                if case in ("tls12","tls12-plain","web"):tls="12"
                                if ech:
                                    key="live.pem"
                                    if case=="rotate":
                                        key="rotated.pem"
                                        if len(wires)==2:cert=public
                                    if case in ("reject","untrusted-reject"):
                                        key="-";cert=public if case=="reject" else "unrelated.test"
                                if case in ("badcert","badcert-plain"):cert="unrelated.test"
                                extra=b"X-PGHB-IP: 203.0.113.7\r\nX-PGHB-TLS: TLSv1.3\r\n"
                                if kind=="diag":extra+=b"X-PGHB-Nonce: "+(b"stale" if case=="nonce" else b"x"*32)+b"\r\n"
                                payload=reply(b"incorrect" if case=="badbody" else body,code=503 if case=="http" else 200,extra=extra)
                            path=folder/"response";path.write_bytes(payload)
                            client.setblocking(True)
                            job=subprocess.run([str(root/"ech-server"),str(root/(cert+".crt")),str(root/(cert+".key")),str(root/key) if key!="-" else "-",tls,str(path)],stdin=client,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
                            lines=job.stdout.decode().splitlines()
                            assert job.returncode==0,(job.returncode,job.stderr[-250:])
                            if os.environ.get("PG_DEBUG") and job.stderr: print(job.stderr[-180:])
                            events.append(lines[0] if lines else "closed")
                            if len(lines)>1:
                                requests.append((host,lines[1]))
                                if host==resolver:assert lines[1]=="GET "+url+" HTTP/1.1 nonce=0",lines[1]
                                else:assert lines[1]==("GET /f HTTP/1.1 nonce=1" if kind=="diag" else "GET / HTTP/1.1 nonce=0")
                        except Exception as ex:errors.append(str(ex) or repr(ex))
            th=threading.Thread(target=accept);th.start()
            try:
                for i in range(again or 1):
                    if case=="ttl" and i:time.sleep(1.2)
                    start=time.monotonic()
                    p=subprocess.run([lua,str(folder/"client.lua"),kind,str(port),str(timeout)],capture_output=True,text=True,env=env,timeout=8)
                    elapsed=time.monotonic()-start
                    assert p.returncode==0,(case,p.returncode,p.stderr[-300:])
                    values=p.stdout.strip().split()
                    assert values[2:]==[status,result],(case,i,values)
                    if case in ("slow","stall"):assert elapsed < timeout/1000+.25,(case,elapsed)
            finally:
                done.set();th.join(10);auth.unlink()
            print(case,values,len(wires),wires[:3],events[:3],errors,flush=True)
            assert not errors and not th.is_alive()
            assert wires==expected,(case,expected,wires)
            assert values[2:]==[status,result],(case,values)
            if status=="accepted":
                assert "TLSv1.3 1 "+origin+" "+public+" X25519MLKEM768" in events,events
            if status in ("unavailable","fallback") and result=="ok":
                assert events[-1]=="TLSv1.3 -103 - - X25519MLKEM768",events
            if result=="ok":
                assert len([x for x in requests if x[0]==origin])==(again or 1)
    run("positive",[dns]+[encrypted]*60,"accepted",again=60)
    run("diagnostics",[dns]+[encrypted]*20,"accepted",kind="diag",again=20)
    run("rotate",[dns,encrypted,encrypted],"accepted",kind="diag")
    run("reject",[dns,encrypted,plain],"fallback",kind="diag")
    run("empty",[dns,plain,plain],"unavailable",again=2)
    run("badcert",[dns,encrypted],"attempted","transport_error")
    run("nonce",[dns,encrypted],"accepted","nonce_mismatch","diag")
    print("PASS authenticated SOCKS5h on both connections, 60 consecutive ordinary and 20 diagnostic ECH requests, real nonce, rotation, authenticated rejection, negative cache and errors")
