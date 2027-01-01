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
from urllib.parse import unquote
import sys,csv,hashlib,collections,json,re
assert P.cwd().name=='2.0.1'
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
 return h.hexdigest()
def mf(d):return {str(p.relative_to(d)):sha(p) for p in d.rglob('*') if p.is_file()}
def table(path):
 with P(path).open(encoding='utf-8-sig')as f:
  return list(csv.DictReader(f,delimiter='\t'if path.endswith('tsv')else','))
def contents(f):
 return {s[66:]:s[:64] for s in P(f).read_text().splitlines()if s}
base=P((_lab_root + '/sources/2.0.1'))
assert sha(P('source.sha256'))=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
assert sha(P('src.tar'))=='35a3da9993cc201eb2fd1511da2789ceab2b0f2e471a0b197a6c7c9f789fc9df'
a=contents('source.sha256')
assert len(a)==397 and a==mf(P('src'))
b=mf(base/'源码')
print('Frozen source verified',len(a),'unchanged at origin',a==b)
if a!=b:print('Changed since freeze',sorted(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k)))
assert sha(base/'验证记录/r2/source.sha256')=='33c4b80347d2144991b1ffbaf08e9b639afc52d24771dbc9f2c9e1c4b7da246e'
assert sha(P('candidate/SHA256SUMS'))=='81223053e1e700abc5220b23d98fcd54eaef912ee8505badec5f475a6fbc037c'
for d in ('wording','docshots','candidate'):
 lines=contents(d+'/SHA256SUMS')
 for p,h in lines.items():assert sha(P(d)/p)==h,p
 print(d,len(lines))
if '--first'in sys.argv:sys.exit(0)
failed=[]
assert sha(P('回传索引.tsv'))=='30d5558769aa0d01dbf8d11b4b8c6030fbc231141c270c14815cd0df0a5078b3'
trans=table('回传索引.tsv')
for row in trans:
 p=P(row['路径'])
 assert not p.is_absolute()and '..'not in p.parts
 if p.parts[0]=='docshots':p=P('runner_docshots',*p.parts[1:])
 if not p.is_file() or p.stat().st_size!=int(row['字节数']) or sha(p)!=row['SHA256']:failed.append(str(p))
print('Transferred',len(trans),'errors',len(failed),failed[:20])
assert not failed
cases=[json.loads(p.read_text()) for p in P('runs').glob('*/case.json')]
reader=[c for c in cases if c['code']=='reader']
assert len(reader)==1 and reader[0]['result']=='executed'
assert sha(P('UI实测矩阵.html'))==reader[0]['kit']['QA.html']
status=json.loads(P('checks/shutdown.json').read_text())
assert status['boots']==status['exits'] and not status['nonzero'] and not status['active_QEMU'] and not status['remaining_images_or_dirs']
matrix=table('analysis/UI实测矩阵.csv')
assert len(matrix)==1230 and len({(r['系统'],r['语言'],r['视口宽'],r['页面']) for r in matrix})==1230
assert len({r['证据目录']+'/'+r['截图'] for r in matrix})==1230
for r in matrix:
 p=P(r['证据目录'])/r['截图']
 assert p.read_bytes()[:8]==b'\x89PNG\r\n\x1a\n' and r['方向正确']=='True'and r['标签是否吻合']=='True',r
print('Reader digest',sha(P('UI实测矩阵.html')),'shots',len(matrix),'cases',len(cases),'VMs',status['exits'])
for name in ('status/evidence.sha256','wizard/files.sha256','confirm/SHA256SUMS'):
 hashes=contents(name)
 for p,digest in hashes.items():assert sha(P(p))==digest,p
 print(name,len(hashes))
if '--data'in sys.argv:sys.exit(0)
n=0
for f in [P('验收总结.md'),P('界面问题与复现.md'),P('构建与测试说明.md')]+[p for d in ('wording','docshots','wizard','status','confirm','checks') for p in P(d).rglob('*.md')]:
 for url in re.findall(r'\]\((<?[^)\n]+>?)\)',f.read_text()):
  name=unquote(url.strip('<>').split('#')[0])
  if not name or '://'in name:continue
  p=f.parent/name
  if not p.exists():failed.append((str(f),name))
  else:n+=1
print('Local links',n,'missing',len(failed),failed[:12])
assert not failed
if '--seal'in sys.argv:
 files=sorted(p for p in P('.').rglob('*')if p.is_file()and p!=P('SHA256SUMS')and p.name!='.DS_Store')
 assert not any(p.is_symlink() for p in files)
 with P('SHA256SUMS').open('w') as f:
  for p in files:f.write(sha(p)+'  '+str(p)+'\n')
 print('Manifest',len(files),sha(P('SHA256SUMS')))
