if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,hashlib,os,unicodedata,json,re,collections,sys,urllib.parse
os.chdir(P(__file__).resolve().parent)
N=lambda k:unicodedata.normalize('NFC',str(k))
def sha(p):
 p=P(p)
 with p.open('rb') as fp:
  h=hashlib.sha256()
  for block in iter(lambda:fp.read(1024*1024),b''):h.update(block)
 return h.hexdigest()
def rows(f,dlm=','):
 return list(csv.DictReader(open(f,encoding='utf-8-sig'),delimiter=dlm))
index=rows('远端完整索引.tsv','\t')
assert sha('远端完整索引.tsv')=='19a7bf3bad73cdf375f4ae97ba5f0e5995afa96ec4d840e23d62b623dd693933'
local={x['Mac 相对路径']:x['SHA-256'] for x in index if x['Mac 相对路径']}
actual={N(p):sha(p)for p in P('.').rglob('*') if p.is_file() and p.name not in ['.DS_Store'] and str(p)!='SHA256SUMS'}
mismatch=[p for p,h in local.items() if actual.get(p)!=h]
print('indexed',len(index),'mirrored',len(local),'missing or changed',len(mismatch),mismatch[:8])
assert not mismatch
mat=rows('analysis/UI实测矩阵.csv')
assert len(mat)==1230 and len(set(row['证据目录']+'/'+row['截图'] for row in mat))==1230
assert len(rows('analysis/按钮测量.csv'))==sum(int(x['页面按钮数']) for x in mat)==14460
for x in mat:
 f=P(x['证据目录'])/x['截图']
 assert f.is_file() and x['方向正确']==x['标签是否吻合']=='True' and x['版本']=='2.0.0 (r8)',f
assert all(x['版本号核实']==x['UI四资源核实']==x['x86包核实']=='True'for x in rows('analysis/运行环境.csv'))
runs={v for k,v in local.items() if k.startswith('runs/')}
for p,h in actual.items():
 if p.startswith(('首轮/','关键截图/')):assert h in runs,p
print('matrix',len(mat),'zoom rows',len(rows('analysis/原生缩放.csv')),'run PNG',sum(k.startswith('runs/')and k.endswith('.png')for k in actual),'local count',len(actual))
if '--seal' in sys.argv:
 for n in ('验收总结.md','问题清单.md','复跑与证据索引.md','代码测试/代码测试.md','arm/ARM验收.md','net/网络回归.md','flows/交互验收.md'):
  p=P(n)
  for path in re.findall(r'\]\(([^()]+)\)',p.read_text()):
   if '://' in path or path.startswith('#') or path=='SHA256SUMS':continue
   assert (p.parent/urllib.parse.unquote(path.strip('<>').split('#')[0])).exists(),(n,path)
 with open('SHA256SUMS','w') as t:
  for n,h in sorted(actual.items()):t.write(h+'  '+n+'\n')
 print('SHA256SUMS',sha('SHA256SUMS'))
else:
 if P('SHA256SUMS').is_file():
  assert all(actual.get(s[66:])==s[:64] for s in P('SHA256SUMS').read_text().splitlines())
  print('local manifest OK')
