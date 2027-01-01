"""DNS resolution through the tested gateway, then real TLS visits to the controlled sites."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import *
import http.client
def resolve(name,n):
 packet=struct.pack('!HHHHHH',n,256,1,0,0,0)+b''.join(bytes([len(s)])+s.encode()for s in name.split('.'))+b'\0\0\1\0\1'
 with S.socket(S.AF_INET,S.SOCK_DGRAM)as s:
  s.settimeout(2.0);s.connect(('10.77.0.1',29539 if (D/'dyn').is_file()and not (D/'native').is_file()else 53));s.send(packet);resp=s.recv(1024)
  qid,flags,qn,na,ns,ad=struct.unpack('!HHHHHH',resp[:12]);write('responses',name=name,rcode=flags&15,flags=flags,answers=na,sections=[qn,ns,ad],same=n==qid)
  assert resp[:2]==packet[:2] and na==1,'no-address'
  q=len(packet)
  if resp[q]&0xc0==0xc0:q+=2
  else:
   while resp[q]:q+=1+resp[q]
   q+=1
  assert resp[q:q+4]==b'\0\1\0\1' and resp[q+8:q+10]==b'\0\4'
  return S.inet_ntoa(resp[q+10:q+14])
def activity(dur):
 t0=clock();end=t0+dur;idx=0
 active=(D/'main').exists()
 bursts=active and (D/'bursts').exists()
 ctx=ssl.create_default_context(cafile=str(D/'local.crt'))
 while clock()<end and not (D/'stop').exists():
  if bursts and (clock()-t0)%51>23:
   time.sleep(.21);continue
  idx+=1;n=idx+(int(sys.argv[2]) if len(sys.argv)>2 else 10 if active else 0);name=('m%d.qa-lab.googlevideo.com'if (D/'builtin').exists()else 'm%d.zone.example.net')%n;row={'window':sys.argv[3] if len(sys.argv)>3 else '', 'host':name,'n':n,'start':clock()}
  try:
   ip=resolve(name,n);row.update(ip=ip,resolved=clock())
   assert ip=='9.9.10.'+str(11 if (D/'fixed').is_file()else 11+n%(223 if (D/'dyn').is_file()else 12))
   with S.create_connection((ip,443),2.8)as raw,ctx.wrap_socket(raw,server_hostname=name)as s:
    s.sendall(('GET /health HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%name).encode())
    h=http.client.HTTPResponse(s);h.begin();row['code']=h.status;h.read()
  except Exception as err:row['err']=type(err).__name__;row['detail']=str(err)[:130]
  write('visits',**row)
  time.sleep(max(.03,(.27 if active and (D/'multi').is_file() else .75 if bursts else 1.61)-clock()+row['start']))
if __name__=='__main__':activity(float(sys.argv[1]))
