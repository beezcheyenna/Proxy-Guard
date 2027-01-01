if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,os,json,hashlib,tempfile,subprocess as sp,stat,re
from pathlib import Path as P
o=P(os.environ['out']);w=P.cwd()
def readvm(dir,id):
 assert re.fullmatch('[a-zA-Z0-9_-]+',id)
 root=w.parent/dir;d=root/'artifacts/v14/runs'/id;m=json.loads((d/'manifest.json').read_bytes())
 assert m['id']==id and m['powered_off'] and m['stopped']and m['status']==0
 f=root/'vm/v14/run'/id[-23:]/'overlay.qcow2'
 if not f.exists():print('archived',id);return
 assert f.is_file()and f.resolve()==f
 info=json.loads(sp.check_output(['qemu-img','info','--output=json',str(f)]))
 assert info['format']=='qcow2'and info['full-backing-filename']==m['base']
 output=sp.check_output(['qemu-io','-f','qcow2','-r','-c','read -v 0 512',str(f)]).decode()
 buf=bytes.fromhex(''.join(row[11:58]for row in output.splitlines()if re.match('^[a-f0-9]{8}: ',row)))
 assert len(buf)==512 and buf[510:]==b'\x55\xaa' and buf[466]==131
 offset=int.from_bytes(buf[470:474],'little')*512;size=int.from_bytes(buf[474:478],'little')*512
 assert 0<offset<info['virtual-size'] and 0<size<=info['virtual-size']-offset
 with tempfile.TemporaryDirectory(dir=w/'tmp',prefix='image-audit-')as td:
  t=P(td)/'test.img'
  sp.run(['qemu-img','convert','-m','1','-O','raw','--image-opts',f'driver=raw,offset={offset},size={size},file.driver=qcow2,file.file.driver=file,file.file.filename={f}',str(t)],check=True)
  def fs(cmd):
   result=sp.run(['debugfs','-R',cmd,str(t)],capture_output=True,check=True)
   return result.stdout
  assert b'network' in fs('ls -l /etc/config')
  print(id,dir)
  for path in ('/etc/config','/etc','/opt/pgvm','/usr/lib/opkg/info'):
   names=[l.split()[-1] for l in fs('ls -l '+path).decode().splitlines() if l.strip()and any(v in l for v in ('proxy_guard','proxy-guard','boot019'))]
   print(path,','.join(names))
  for path in ('/etc/config/proxy_guard','/etc/config/proxy_guard-opkg','/etc/config/proxy_guard-opkg.backup','/opt/pgvm/boot019-before-fresh.conf'):
   data=fs('cat '+path)
   if data:print(path,len(data),hashlib.sha256(data).hexdigest())
  print('installed',b'Package: luci-app-proxy-guard\n'in fs('cat /usr/lib/opkg/status'))
for d in sys.argv[1:]:
 group,ref=d.split('/')
 assert group in ('steady17','other17','core17')
 readvm(group,ref)
