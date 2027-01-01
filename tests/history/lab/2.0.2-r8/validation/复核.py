if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from hashlib import sha256
import tarfile,io,sys,subprocess,difflib,re
out=P(__file__).resolve().parent
base=out.parent.parent
old=base/'r7/src'
new=base/'r8/src'
digest=lambda x:sha256(x).hexdigest()
def source(d):
 return {str(p.relative_to(d)):p.read_bytes() for p in sorted(d.rglob('*')) if p.is_file()}
a,b=map(source,[old,new])
assert a.keys()==b.keys()
def verify(files,manifest):
 records={l.split('  ./',1)[1]:l.split()[0] for l in manifest.read_text().splitlines()}
 assert {k:digest(v) for k,v in files.items()}==records
verify(a,base/'r7/validation/source.sha256')
verify(b,out/'source.sha256')
print('PASS verified r7 and r8 source inventories',len(a),len(b))
src_changes=[k for k in a if a[k]!=b[k]]
(out/'改动.tsv').write_text('文件\tr7 SHA-256\tr8 SHA-256\n'+''.join(f'{k}\t{digest(a[k])}\t{digest(b[k])}\n' for k in src_changes))
print('Changed files',len(src_changes))
assert a['package/Makefile'].replace(b'PKG_RELEASE:=7',b'PKG_RELEASE:=8')==b['package/Makefile']
assert a['package/root/usr/lib/proxy-guard/core.lua'].replace(b'M.PACKAGE_RELEASE = 7',b'M.PACKAGE_RELEASE = 8')==b['package/root/usr/lib/proxy-guard/core.lua']
diff=subprocess.run(['git','-c','core.quotePath=false','diff','--binary','--no-index','--','r7/src','r8/src'],stdout=subprocess.PIPE,cwd=base)
assert diff.returncode==1
(out/'源码差异.patch').write_bytes(diff.stdout)
for d,more in [(old,[]),(new,['--reverse'])]:
 subprocess.run(['git','apply','--check','-p3',*more,str(out/'源码差异.patch')],cwd=d,check=True)
print('PASS diff in both directions, version-only Makefile and core.lua')
def archive(content):
 with tarfile.open(fileobj=io.BytesIO(content)) as tar:
  return {m.name.removeprefix('./'):(m.mode,tar.extractfile(m).read()) for m in tar if m.isfile()}
def get(d):
 p=next(d.glob('*.ipk'));raw=p.read_bytes()
 assert (d/'SHA256SUMS').read_text().split()==[digest(raw),p.name]
 print('Verified',p.name,digest(raw))
 return archive(raw)
x,y=get(base/'构建产物/r7'),get(out/'checks/candidate')
if '--final' in sys.argv:
 z=get(base/'构建产物/r8')
 assert z==y and next((base/'构建产物/r8').glob('*.ipk')).read_bytes()==next((out/'checks/candidate').glob('*.ipk')).read_bytes()
 print('PASS final package matches installed candidate byte-for-byte')
changes=[]
for section in ['data','control']:
 key=section+'.tar.gz'
 l,r=archive(x[key][1]),archive(y[key][1])
 assert l.keys()==r.keys()
 print(section,len(l),'files')
 for name in l:
  assert l[name][0]==r[name][0]
  c,d=l[name][1],r[name][1]
  if c==d:continue
  changes.append((section,name,digest(c),digest(d)))
  if section=='control':
   assert name=='control'
   actual=lambda pkg:b'Installed-Size: '+str(sum(len(item[1]) for item in archive(pkg['data.tar.gz'][1]).values())).encode()
   assert actual(x) in c and actual(y) in d
   assert c.replace(b'Version: 2.0.2-7',b'Version: 2.0.2-8').replace(actual(x),actual(y))==d
  elif name=='usr/lib/proxy-guard/core.lua':
   assert c.replace(b'M.PACKAGE_RELEASE = 7',b'M.PACKAGE_RELEASE = 8')==d
  else:
   assert re.fullmatch(r'www/luci-static/resources/(proxy_guard_(setup|i18n)|view/proxy-guard/overview)\.js|usr/lib/lua/luci/i18n/proxy-guard\.(zh-cn|ja|ru|fa|en)\.lmo',name),name
(out/'IPK差异.tsv').write_text('分区\t文件\tr7 SHA-256\tr8 SHA-256\n'+''.join('\t'.join(line)+'\n' for line in changes))
for row in changes: print(*row[:2])
print('PASS same file list, permissions, hooks, protection logic and native binaries')
