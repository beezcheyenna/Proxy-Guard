if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import collections,json,hashlib,os,csv,re,unicodedata
from urllib.parse import unquote
os.chdir(P(__file__).resolve().parent)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def rows(p):
 return list(csv.DictReader(open(p,encoding='utf-8-sig'),delimiter='\t'if p.endswith('.tsv')else','))
norm=lambda s:unicodedata.normalize('NFC',str(s))
files={norm(p):sha(p)for p in P('.').rglob('*') if p.is_file()and p.name not in ['.DS_Store']and str(p)!='SHA256SUMS'}
n=0
for r in rows('checks/index.tsv'):
 name=r['相对路径']
 if name.startswith(('candidate/','baseline/','src/','staging/','v1/')):continue
 assert files.get(name)==r['SHA256'],name
 n+=1
print('Ubuntu files matched',n)
src=json.loads(P('实际改动.json').read_text())['相对冻结开发源码改动']
expected={r['相对路径'][4:]:r['SHA256']for r in rows('checks/index.tsv') if r['相对路径'].startswith('src/')}
assert all(h==expected[k] for k,h in src.items())
print('source matches',len(src))
mat=rows('analysis/UI实测矩阵.csv')
for r in mat:assert (P(r['证据目录'])/r['截图']).is_file(),r['截图']
print('pages',len(mat))
for name in ['修复记录.md','修复前后.html','UI实测矩阵.html']:
 s=P(name).read_text()
 links=re.findall(r'\]\(([^()]+)\)',s) if name.endswith('md')else re.findall(r'(?:href|src)="([^"]+)"',s)
 for link in links:
  if '://' in link:continue
  path=unquote(link.strip('<>').split('#')[0])
  assert P(path).exists(),(name,path)
 print(name,len(links))
with open('SHA256SUMS','w')as out:
 for n,h in sorted(files.items()):out.write(h+'  '+n+'\n')
print('Mac files',len(files),'SHA256SUMS',sha(P('SHA256SUMS')))
