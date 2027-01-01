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
import json,hashlib,csv,collections
old=P((_lab_root + '/projects/2.0.0-r9'))
read=lambda p: [json.loads(s) for s in p.read_text().splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
runs={}
with open('analysis/工具栏对照.csv','w',encoding='utf-8-sig',newline='')as f:
 w=csv.writer(f)
 w.writerow('组 版本 固件 宽度 页宽 工具栏可滚距离 获焦前裁掉 获焦后裁掉 焦点 中心命中 右边缘命中 手动滚动后裁掉 滚动后右边缘命中 获焦截图 手动滚动截图'.split())
 for p in sorted([*P('baseline9').glob('*/case.json'),*P('runs').glob('*/case.json')]):
  m=json.loads(p.read_text());k=m['code'];r=p.parent;fw=m['fw']
  if not k.startswith(('pkg-bar10-','bar9-')) or m['result']!='executed':continue
  version=m['variant'];n=int(version[1:])
  base=old if n==9 else P('.')
  assert sha(base/'candidate/SHA256SUMS')=={9:'af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba',10:'861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d'}[n]
  ver=(r/fw/'verify.txt').read_text()
  assert any(line.split()[0]in ver for line in (base/'candidate/SHA256SUMS').read_text().splitlines() if 'x86_64' in line)
  path=r/'browser/evidence';ev=read(path/'ui.jsonl');d={e['id']:e.get('value')for e in ev}
  if n==9:
   for f in r.rglob('*'):
    if f.is_file():assert sha(f)==sha(old/'runs'/r.name/f.relative_to(r))
  assert sha(base/m['script']/'ui/check.cjs')==m['kit']['ui/check.cjs']
  runs[(fw,version)]=m['kit']['ui/check.cjs']
  print(k,'reviews',[e['id']for e in ev if e.get('result')=='review' or e['id']=='driver-error'],'dialog',d.get('dialog.buttons'),'768',d.get('bar-768.tab',{}).get('clip'),'complete',d.get('complete'))
  assert d['complete'] and d['dialog.buttons'] and (n==9 or d['verdict']==[])
  widths=[]
  for key,x in d.items():
   if not (key.startswith('bar-') and key.endswith('.tab')):continue
   z=key.split('.')[0]
   pre=d[z+'.before'];after=d.get(z+'.scroll',{})
   shot=path/(z+'-tab.png');post=path/(z+'-scroll.png')
   assert shot.is_file() and (not after or post.is_file())
   w.writerow([k,version,fw,x['width'],x['doc'],x['limit'],pre['clip'],x['clip'],x['focused'],x['center'],x['right'],after.get('clip',''),after.get('right',''),shot,post if after else''])
   widths.append(x['width'])
   if n==10:
    assert x['width']==x['doc'] and x['limit']==pre['limit']==pre['clip']==x['clip']==0 and x['focused'] and x['center'] and x['right'] and not after,(k,z,pre,x)
  assert widths==[768,601,640,720,760,768,775,780,800,820,1024]
assert len(set(runs.values()))==1 and len(runs)==4, runs

