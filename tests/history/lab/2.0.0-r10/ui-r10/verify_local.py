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
import csv,re,json,hashlib,os,unicodedata,urllib.parse,sys,zipfile
root=P.cwd()
def sha(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  for part in iter(lambda:f.read(1048576),b''):h.update(part)
 return h.hexdigest()
def read(n):
 with P(n).open(encoding='utf-8-sig')as f:return list(csv.DictReader(f,delimiter='\t'if n.endswith('.tsv')else','))
norm=lambda s:unicodedata.normalize('NFC',str(s))
raw={norm(f):sha(f) for f in P('.').rglob('*')if f.is_file() and f.name!='.DS_Store' and str(f)!='SHA256SUMS'}
r=read('远端完整索引.tsv')
for x in r:
 if x['转存Mac']=='1':
  assert raw.get(x['相对路径'])==x['SHA256'],x['相对路径']
print('Matched remote files',sum(x['转存Mac']=='1' for x in r))
src=P((_lab_root + '/sources/2.0.0/src'))
mac={str(f.relative_to(src)):sha(f)for f in src.rglob('*')if f.is_file() and f.relative_to(src).parts[0]!='.idea' and f.name!='.DS_Store' and not f.name.startswith('._')}
assert mac==json.loads(P('mac.json').read_text())
print('Mac development source unchanged',len(mac))
grid=read('analysis/UI实测矩阵.csv')
assert len(grid)==1230 and len(read('analysis/按钮测量.csv'))==14460
for x in grid:
 assert (P(x['证据目录'])/x['截图']).is_file()
 assert x['版本']=='2.0.0 (r10)'
for x in read('analysis/原生缩放.csv'):assert P(x['原图']).exists(),x['原图']
for x in read('analysis/整包安装.csv'):assert P(x['证据']).is_dir()
print('Grid',len(grid))
with open('SHA256SUMS','w')as out:
 for n,h in sorted(raw.items()):out.write(h+'  '+n+'\n')
for file in ['验收总结.md','防火墙重载归因.md','构建与复测说明.md','工具栏对照.html','UI实测矩阵.html','codecheck/delivery/代码测试.md','net/网络回归.md','arm/ARM验收.md','flows/交互验收.md']:
 p=P(file);s=p.read_text()
 links=re.findall(r'\]\(([^()]+)\)',s)if file.endswith('md')else re.findall(r'(?:href|src)="([^"]+)"',s)
 for link in links:
  if '://' in link:continue
  dest=urllib.parse.unquote(link.strip('<>').split('#')[0])
  assert (p.parent/dest).exists(),(file,dest)
 print(file,len(links))
print('Mac',len(raw),sha(P('SHA256SUMS')))
