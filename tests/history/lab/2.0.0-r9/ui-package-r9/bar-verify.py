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
old=P((_lab_root + '/projects/2.0.0-r8'))
read=lambda p: [json.loads(s) for s in p.read_text().splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
runs={}
with open('analysis/工具栏对照.csv','w',encoding='utf-8-sig',newline='')as f:
 w=csv.writer(f)
 w.writerow('组 版本 固件 宽度 页宽 工具栏可滚距离 获焦前裁掉 获焦后裁掉 焦点 中心命中 右边缘命中 手动滚动后裁掉 滚动后右边缘命中 获焦截图 手动滚动截图'.split())
 for p in sorted(P('runs').glob('*/case.json')):
  m=json.loads(p.read_text());k=m['code'];r=p.parent;fw=m['fw']
  if not k.startswith(('bar8-','bar9-')) or m['result']!='executed':continue
  version=m['variant'];n=int(version[-1])
  base=old if n==8 else P('.')
  assert sha(base/'candidate/SHA256SUMS')=={8:'3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52',9:'af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba'}[n]
  ver=(r/fw/'verify.txt').read_text()
  assert any(line.split()[0]in ver for line in (base/'candidate/SHA256SUMS').read_text().splitlines() if 'x86_64' in line)
  f=r/'browser/evidence';ev=read(f/'ui.jsonl');d={e['id']:e.get('value')for e in ev}
  runs[(fw,version)]=m['kit']['ui/check.cjs']
  print(k,'reviews',[e['id']for e in ev if e.get('result')=='review' or e['id']=='driver-error'],'dialog',d.get('dialog.buttons'),'768',d.get('bar-768.tab',{}).get('clip'),'complete',d.get('complete'))
  for key,x in d.items():
   if not (key.startswith('bar-') and key.endswith('.tab')):continue
   z=key.split('.')[0]
   pre=d[z+'.before'];after=d.get(z+'.scroll',{})
   shot=f/(z+'-tab.png');post=f/(z+'-scroll.png')
   assert shot.is_file() and (not after or post.is_file())
   w.writerow([k,version,fw,x['width'],x['doc'],x['limit'],pre['clip'],x['clip'],x['focused'],x['center'],x['right'],after.get('clip',''),after.get('right',''),shot,post if after else''])
assert len(set(runs.values()))<=1

