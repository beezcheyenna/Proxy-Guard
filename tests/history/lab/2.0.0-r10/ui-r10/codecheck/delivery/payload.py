"""Verify and compare both generations of packages in a read-only SDK inspection."""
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
import json,io,hashlib,tarfile,subprocess,collections
baseline=P((_lab_root + '/projects/2.0.0-r9/candidate'))
updated=P('../candidate').resolve()
tool=(_lab_root + '/tmp/lab-base/builds/25-x86-64/staging_dir/host/bin/apk')
key='proxy-guard-local.pem'
def digest(data):return hashlib.sha256(data).hexdigest()
def files(base,expected):
 f=base/'SHA256SUMS'
 assert digest(f.read_bytes())==expected
 m={k:h for h,k in (line.split()for line in f.read_text().splitlines())}
 assert len(m)==12
 for k,h in m.items():
  assert digest((base/k).read_bytes())==h,k
 return m
r9=files(baseline,'af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba')
r10=files(updated,'861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d')
assert r9[key]==r10[key]
def ipk(f):
 with tarfile.open(f) as t:
  with tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read())) as a:
   entries={m.name.removeprefix('./'):(digest(a.extractfile(m).read()),m.mode,m.uid,m.gid)for m in a if m.isfile()}
   assert len(entries)==sum(1 for m in a if m.isfile())
  with tarfile.open(fileobj=io.BytesIO(t.extractfile('./control.tar.gz').read())) as a:
   scripts={m.name.removeprefix('./'):digest(a.extractfile(m).read())for m in a if m.isfile()and m.name.removeprefix('./')!='control'}
   deps=next(l for l in a.extractfile('./control').read().decode().splitlines()if l.startswith('Depends: '))
 return entries,scripts,deps
def apk(f):
 meta=json.loads(subprocess.check_output([tool,'adbdump','--format','json',f]))
 entries={}
 for folder in meta['paths']:
  for item in folder.get('files',[]):
   name='/'.join(x for x in [folder.get('name',''),item['name']]if x)
   if name.startswith('lib/apk/packages/'):continue
   assert name not in entries
   acl=item['acl']
   entries[name]=(item['hash'],acl['mode'],acl['user'],acl['group'])
 return entries,meta['scripts'],sorted(meta['info']['depends'])
counts=collections.Counter()
changed={'www/luci-static/resources/view/proxy-guard/overview.js','usr/lib/proxy-guard/core.lua'}
with P('payload.tsv').open('w') as out:
 print('package','file','status','mode','r9_sha256','r10_sha256',sep='\t',file=out)
 for name in sorted(x for x in r10 if x.endswith(('.ipk','.apk'))):
  read=ipk if name.endswith('.ipk') else apk
  old=name.replace('2.0.0-10_','2.0.0-9_').replace('2.0.0-r10_','2.0.0-r9_')
  assert old in r9 and old!=name
  a,sa,da=read(baseline/old)
  b,sb,db=read(updated/name)
  assert set(a)==set(b) and len(a)==103
  assert da==db and sa==sb,(name,'different dependencies or hooks')
  assert all(a[k][1:]==b[k][1:] for k in a)
  assert {k for k in a if a[k]!=b[k]}==changed
  for path in sorted(a):
   stat='updated' if path in changed else 'identical'
   counts[stat]+=1
   print(name,path,stat,oct(a[path][1]),a[path][0],b[path][0],sep='\t',file=out)
  print('PASS',name,'103 files, same permissions, dependencies and hooks, changed',*sorted(changed))
assert counts=={'identical':1010,'updated':20}
print('10 pairs',dict(counts))
