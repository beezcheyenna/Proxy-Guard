if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import json,hashlib,sys,tarfile,csv,subprocess,io
version=P((_lab_root + '/sources/2.0.2'))
def h(data):return hashlib.sha256(data).hexdigest()
def unpack(path,sha,rel):
 f,=path.glob('*.ipk')
 assert f.name=='luci-app-proxy-guard_2.0.2-'+str(rel)+'_x86_64.ipk'
 assert h(f.read_bytes())==sha==(path/'SHA256SUMS').read_text().split()[0]
 content={}
 with tarfile.open(f) as t:
  assert t.extractfile('./debian-binary').read().strip()==b'2.0'
  for part in ('control','data'):
   with tarfile.open(fileobj=t.extractfile('./'+part+'.tar.gz')) as a:
    for v in a:
     if v.isdir():continue
     assert v.isfile() and not v.name.startswith('/') and '..' not in P(v.name).parts
     k=part+'/'+v.name.removeprefix('./')
     assert k not in content
     b=a.extractfile(v).read()
     content[k]=(v.mode, v.uid,v.gid,b)
     if k=='control/control':
      assert ('Version: 2.0.2-'+str(rel)+'\n') in b.decode()
      assert 'Architecture: x86_64' in b.decode()
     if k in ['control/'+it for it in ('prerm','postrm','preinst','postinst')]:
      subprocess.run(['/bin/sh','-n'],input=b,check=True)
 return content
old=unpack(version/'构建产物/r9','5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b',9)
new=unpack(P(sys.argv[1]) if len(sys.argv)>1 else P('checks/candidate'),'ac2a845f0fdd3738507b26fbe5a77ad7fbc4291e0d4080b803ec65951e78a905',10)
assert old.keys()==new.keys()
assert sum(k.startswith('data/') for k in old)==105
changes=set()
with open('checks/package.tsv','w')as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n')
 w.writerow(('path','mode','r9','r10','changed'))
 for k in sorted(old):
  a,b=old[k],new[k]
  assert a[:3]==b[:3] and b[1]==b[2]==0,k
  w.writerow([k,oct(b[0]),h(a[-1]),h(b[-1]),int(a!=b)])
  if a!=b:changes.add(k)
  if k.startswith('data/'):
   path=version/'r10/src/package/root'/k[5:]
   if path.is_file():assert b[-1]==(path.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.2 (r10)') if path.name=='overview.js' else path.read_bytes()),k
print('Entries',len(new),'changed',len(changes),*sorted(changes),sep='\n')
allowed={'control/control','control/prerm','data/usr/lib/lua/luci/i18n/proxy-guard.ru.lmo','data/www/luci-static/resources/view/proxy-guard/overview.js'}
allowed.update('data/usr/lib/proxy-guard/'+k for k in ['core.lua','passwall-path.lua','passwall-events.sh','worker.lua','passwall-batch.lua'])
assert changes==allowed,changes^allowed
print('PASS payload list, scripts, hashes, modes, ownership and changes')

