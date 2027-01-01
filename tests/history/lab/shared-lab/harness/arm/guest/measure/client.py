if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import threading,socket,ssl,secrets,json,time,sys
assert P('/.pg-arm-lab').exists() and P('/mnt/pg-evidence/opened').exists()
ctx=ssl.create_default_context(cafile='/tmp/pg-offline-fixture/cert.pem')
stop=P('/mnt/pg-evidence/stopped')
lock=threading.Lock()
def send(fam,proto):
 host={4:'9.9.9.10' if proto=='tls' else '9.9.9.9',6:'2001:4860:99::9'}[fam]
 bind={4:'10.77.0.2',6:'fd77:88::2'}[fam]
 while not stop.exists():
  token='/client/'+secrets.token_hex(12)
  q=dict(family=fam,proto=proto,start=time.monotonic(),ok=False)
  try:
   with socket.socket(socket.AF_INET if fam==4 else socket.AF_INET6,socket.SOCK_STREAM if proto=='tls' else socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.bind((bind,0))
    q['source']=sock.getsockname()[0]==bind
    if proto=='tls':
     sock.connect((host,8443))
     with ctx.wrap_socket(sock,server_hostname='one.test') as tls:
      q['tls']=tls.version()
      tls.sendall(('GET '+token+' HTTP/1.0\r\nHost: one.test\r\n\r\n').encode())
      headers,body=tls.makefile('rb').read().split(b'\r\n\r\n',1)
      reply=json.loads(body)
      q['nonce']=reply['path']==token
      q['peer']=reply['local']==host and reply['src']==host
      q['ok']=headers.startswith(b'HTTP/1.0 200') and q['nonce'] and q['peer'] and q['source']
    else:
     sock.sendto(token.encode(),(host,23456))
     data,peer=sock.recvfrom(2048)
     q['nonce']=data==token.encode()
     q['peer']=peer[0]==host and peer[1]==23456
     q['ok']=q['nonce'] and q['peer'] and q['source']
  except (OSError,ValueError,KeyError) as e:q['error']=type(e).__name__
  q['end']=time.monotonic()
  with lock:print(json.dumps(q,separators=(',',':')),flush=True)
  time.sleep(1.25)
protos=['tls','udp'] if 'udp' in sys.argv else ['tls']
workers=[threading.Thread(target=send,args=(f,p)) for f in (4,6) for p in protos]
for w in workers:w.start()
for w in workers:w.join()
