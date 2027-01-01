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
old=unpack(version/'构建产物/r13','9774a01234c1fec60d5aad110dbed3c314a24c2028ac83fc7b4d4228763036e6',13)
new=unpack(P(sys.argv[1]) if len(sys.argv)>1 else P('checks/candidate'),'58b80ac25b8e4bba685ec892ea83d51a6a87cf7ee1e42e0c52ec36fb4e6f306d',14)
assert old.keys()==new.keys()
assert sum(k.startswith('data/') for k in old)==105
changes=set()
with open('checks/package.tsv','w')as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n')
 w.writerow(('path','mode','r13','r14','changed'))
 for k in sorted(old):
  a,b=old[k],new[k]
  assert a[:3]==b[:3] and b[1]==b[2]==0,k
  w.writerow([k,oct(b[0]),h(a[-1]),h(b[-1]),int(a!=b)])
  if a!=b:changes.add(k)
  if k.startswith('data/'):
   path=version/'r14/src/package/root'/k[5:]
   if path.is_file():assert b[-1]==(path.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.2 (r14)') if path.name=='overview.js' else path.read_bytes()),k
print('Entries',len(new),'changed',len(changes),*sorted(changes),sep='\n')
js='data/www/luci-static/resources/view/proxy-guard/overview.js'
core='data/usr/lib/proxy-guard/core.lua'
assert changes=={'control/control',core,js},changes
assert old[core][-1].replace(b'M.PACKAGE_RELEASE = 13',b'M.PACKAGE_RELEASE = 14')==new[core][-1]
def outside_css(js):
 before,sep,rest=js.partition(b'const overviewStyles = `')
 assert sep and b'`;' in rest
 return before+rest.split(b'`;',1)[1]
assert outside_css(old[js][-1]).replace(b'2.0.2 (r13)',b'2.0.2 (r14)')==outside_css(new[js][-1])
print('PASS hashes, permission bits, owner, data, scripts and identical application logic outside the CSS and release number.')

assert old[js][-1].replace(b'2.0.2 (r13)',b'2.0.2 (r14)').replace(b'--pg-surface:#eff8fa; --pg-ink:#153d4b;', b'--pg-surface:#eaf2ff; --pg-ink:#164a9c;')==new[js][-1]
print('PASS only two CSS colors and release numbers changed in package data.')
