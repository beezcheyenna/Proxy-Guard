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

import csv,hashlib,json,struct,re,zlib
from collections import Counter
from pathlib import Path as P
R=P('output')
def load(s):
 return list(csv.DictReader(open('checks/'+s+'.tsv'),delimiter='\t'))
cols=load('图片目录')[0].keys()
images=[]
def push(row,k):
 row=dict(row)
 row['file']=k+'/'+row['file']
 images.append(row)
for i in load('图片目录'):push(i,'playwright')
for i in load('extra-图片目录'):push(i,'extra')
labels={'proxy_client':'代理客户端','check_mode':'连接检测方式','exit_provider':'出口检测方式','schedule_repeat':'重复方式'}
for i in load('narrow'):
 push(dict(file=i['png'],theme=i['theme'],group='俄语下拉框逐档复测',language='Русский',width=i['width'],label=labels[i['field']],note=i['text'],sha=i['sha256']),'narrow')
for path,group in [('supplement','点击恢复后'),('focus','恢复原配置复测')]:
 for f in sorted((R/path/'is24').glob('*.png')):
  if f.stem=='is24-rollback-1440':
   if path=='focus':
    push(dict(file='is24/'+f.name,theme='iStoreOS',group='运行与确认',language='中文',width='1440',label='恢复原配置',note='恢复中 · 单独补拍'),path)
   else:
    push(dict(file='is24/'+f.name,theme='iStoreOS',group='补充复测',language='中文',width='1440',label='恢复按钮刚按下',note='按钮已禁用'),path)
  else:
   i=next(v for v in images if v['file']=='playwright/active/is24/'+f.name)
   push({**i,'file':'is24/'+f.name,'group':'补充复测','note':group+' · '+i['note'],'sha':''},path)
assert set(x['file']for x in images)=={str(f.relative_to(R)) for f in R.rglob('*.png')}
assert len(images)==892
prev={r['file']for r in csv.DictReader(open((_lab_root + '/sources/2.0.2/r10/validation/checks/screenshots.tsv')),delimiter='\t')}
actual={x['file'].split('/',1)[1] for x in images if x['file'].startswith('playwright/')}|{'active/is24/is24-rollback-1440.png'}
assert prev==actual and len(actual)==657
for i in images:
 f=R/i['file'];raw=f.read_bytes()
 assert raw[:8]==b'\x89PNG\r\n\x1a\n' and raw[-8:-4]==b'IEND'
 w,h=struct.unpack('!II',raw[16:24]);pos=8
 while pos<len(raw):
  n=struct.unpack('!I',raw[pos:pos+4])[0];q=pos+n+8
  assert zlib.crc32(raw[pos+4:q])==struct.unpack('!I',raw[q:q+4])[0]
  pos=q+4
 sha=hashlib.sha256(raw).hexdigest()
 assert not i.get('sha') or sha==i['sha']
 i.update(w=w,h=h,sha=sha)
with open('checks/全部截图.tsv','w') as f:
 t=csv.DictWriter(f,fieldnames=cols,delimiter='\t',lineterminator='\n');t.writeheader();t.writerows(images)
P('checks/all-screenshots.sha256').write_text(''.join(i['sha']+'  '+i['file']+'\n'for i in images))
body=P('scripts/gallery.tpl').read_text().replace('完整复测<h1>界面截图总览</h1>', '完整复测<h1>全部界面截图</h1><p>常规复验 657 张（含恢复中补拍），五种语言与窄屏复测 102 张，<a href="narrow/俄语下拉框.html">俄语下拉框逐档对照</a> 72 张，重复操作留档 61 张。</p>').replace('@@DATA@@',json.dumps(images,ensure_ascii=False))
assert not re.search(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',body,re.I)
(R/'截图总览.html').write_text(body)
print(len(images),Counter(i['group'] for i in images))
