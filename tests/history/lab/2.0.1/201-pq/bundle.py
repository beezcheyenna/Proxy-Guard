if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,pathlib,socket,socketserver,ssl,threading,subprocess,time,datetime,contextlib
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec,rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
P=pathlib.Path
D=P.cwd()
a,v=sys.argv[1:3]
arch='x86_64' if a=='x86' else 'aarch64'
rt=D/os.getenv('RUNTIME','runtime')/a
out=D/a/v
fs=out/os.getenv('TEST_DIR','local')
fs.mkdir(exist_ok=True)
prefix=fs/'prefix'
authdir=prefix/'var/run/proxy-guard'
authdir.mkdir(exist_ok=True,parents=True)
now=datetime.datetime.now(datetime.timezone.utc)
pem=ser.Encoding.PEM
def name(s):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,s)])
def cert(k,n,issuer,ca):
 b=x509.CertificateBuilder().subject_name(name(n)).public_key(k.public_key()).issuer_name(issuer.subject if issuer else name(n)).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=not issuer,path_length=None),True)
 if issuer:b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName('unit.test'),x509.DNSName('tls12.test')]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False)
 return b.sign(ca,hashes.SHA256())
def issuer(n):
 key=ec.generate_private_key(ec.SECP256R1())
 c=cert(key,n,None,key)
 (fs/n).write_bytes(c.public_bytes(pem))
 return key,c
root,ca=issuer('trust.pem')
issuer('other.pem')
(fs/'trust.pem').write_bytes((D/'inputs/ca-bundle.crt').read_bytes()+b'\n'+(fs/'trust.pem').read_bytes())
ik=ec.generate_private_key(ec.SECP256R1())
intermediate=x509.CertificateBuilder().subject_name(name('local-test-intermediate')).issuer_name(ca.subject).public_key(ik.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(root,hashes.SHA256())
def context(version,k,chain=True):
 c=cert(k,'unit.test',intermediate,ik)
 s=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);s.minimum_version=s.maximum_version=version
 fd=os.memfd_create('ephemeral')
 try:
  os.write(fd,c.public_bytes(pem)+(intermediate.public_bytes(pem) if chain else b"")+k.private_bytes(pem,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
  s.load_cert_chain('/proc/self/fd/'+str(fd))
 finally:os.close(fd)
 return s
tls12=context(ssl.TLSVersion.TLSv1_2,rsa.generate_private_key(public_exponent=65537,key_size=2048))
tls13=context(ssl.TLSVersion.TLSv1_3,ec.generate_private_key(ec.SECP256R1()))
response=b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\nX-Local: yes\r\n\r\nok'
def take(c,n):
 b=b''
 while len(b)<n:
  x=c.recv(n-len(b))
  if not x:raise EOFError()
  b+=x
 return b
observed=[]
class Socks(socketserver.BaseRequestHandler):
 def handle(self):
  c=self.request;c.settimeout(6)
  assert take(c,1)==b'\x05'
  methods=take(c,take(c,1)[0]);auth=self.server.auth
  if auth:
   assert 2 in methods;c.sendall(b'\x05\x02')
   assert take(c,1)==b'\x01';assert take(c,take(c,1)[0])==b'local'
   assert take(c,take(c,1)[0])==b'fixture'
   c.sendall(b'\x01\x00')
  else:
   assert 0 in methods;c.sendall(b'\x05\x00')
  assert take(c,4)==b'\x05\x01\x00\x03'
  domain=take(c,take(c,1)[0]).decode('ascii')
  assert domain in ('unit.test','tls12.test','wrong.test') and take(c,2)==b'\x01\xbb'
  c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
  try:
   with (tls12 if domain=='tls12.test' else tls13).wrap_socket(c,server_side=True) as s:
    data=b''
    while b'\r\n\r\n' not in data:
     data+=take(s,1)
     assert len(data)<4096
    path=data.split(b' ')[1]
    print('socks5h',domain,path,s.version(),'auth',auth, [r for r in data.split(b'\r\n') if r.lower().startswith(b'user-agent:')])
    assert b'X-PGHB-Nonce: test_01' in data and b'Cache-Control: no-cache' in data
    nonce='bad' if path==b'/nonce' else 'test_01'
    ip='192.0.2.2' if path==b'/ip' else '192.0.2.1'
    body='ネットは広大だわ'.encode() if path!=b'/body' else b'bad'
    h=['HTTP/1.1 200 OK','Content-Length: '+str(len(body)),'Connection: close','X-PGHB-Nonce: '+nonce,'X-PGHB-IP: '+ip,'X-PGHB-TLS: '+s.version()]
    if path==b'/duplicate': h.append('X-PGHB-Nonce: '+nonce)
    s.sendall(('\r\n'.join(h)+'\r\n\r\n').encode()+body)
  except (ssl.SSLError,EOFError,ConnectionResetError) as e:print('peer closed',domain,str(e))
class Http(socketserver.BaseRequestHandler):
 def handle(self):
  self.request.settimeout(3)
  assert self.request.recv(2048).startswith(b'GET ')
  self.request.sendall(response)
class Server(socketserver.ThreadingTCPServer):
 daemon_threads=True
class V6(Server):address_family=socket.AF_INET6
def serve(s):
 threading.Thread(target=s.serve_forever,daemon=True).start()
 return s.server_address[1]
server=Server(('127.0.0.1',0),Socks)
port=serve(server)
authfile=authdir/('socks-local-%s.json'%port)
with open(authfile,'w',opener=lambda path,flags:os.open(path,flags,0o600)) as f:f.write('{"username":"local","password":"fixture"}')
loader=next(rt.glob('ld-musl*'))
def run(mode,kind,cmd,expect):
 libpath=str(rt)
 if mode in ['control','shared','probe']:libpath+=':'+str(out/'shared')
 if mode=='mixed':libpath+=':'+str(out/'openssl-only')
 env={'HOME':str(D/'home'),'TMPDIR':str(D/'tmp'),'PATH':'/usr/bin:/bin','CURL_CA_BUNDLE':str(fs/('other.pem' if kind=='badca' else 'trust.pem')),'OPENSSL_CONF':str(fs/'empty.cnf'),'NO_PROXY':'*'}
 if os.getenv('NO_CONF'):env['OPENSSL_CONF']=str(fs/'missing.cnf')
 else:(fs/'empty.cnf').touch()
 args=['qemu-'+arch,'-L',str(prefix),'-strace',loader,'--library-path',libpath,*cmd]
 p=subprocess.run(args,capture_output=True,env=env,timeout=25)
 trace=p.stderr.decode(errors='replace')
 (fs/(mode+'-'+kind+'.trace')).write_text(trace)
 print(mode,kind,p.returncode,p.stdout.decode(),flush=True)
 if p.returncode:print(trace[-1500:]);raise Exception('run failed')
 for lib in ['libssl.so.3','libcrypto.so.3','libcurl.so.4']:
  lines=[l for l in trace.splitlines() if lib+'"' in l and 'open' in l and '= -1' not in l]
  if lib in expect:
   assert lines and all(str(out) in l for l in lines),lines
  else:assert not lines,lines
 for line in trace.splitlines():
  if 'connect(' in line and 'AF_INET' in line:assert '127.0.0.1' in line or '::1' in line,line
both=['libssl.so.3','libcrypto.so.3']
alllibs=both+['libcurl.so.4']

server.auth=False
mod=out/'static'/'proxy_guard_native.so'
for kind in ['chain','no-intermediate']:
 if kind=='no-intermediate':tls13=context(ssl.TLSVersion.TLSv1_3,ec.generate_private_key(ec.SECP256R1()),False)
 run('static',kind,[rt/'lua5.1',D/'heartbeat.lua',mod,str(port),kind,D/'src/package/root/usr/lib'],[])
authfile.unlink()
print('HEARTBEAT PASS',a,v)
