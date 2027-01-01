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
from collections import Counter
import hashlib,csv,json,re
def events(f):
 return [json.loads(t) for t in f.read_text().splitlines() if t.strip()]
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
orig=P((_lab_root + '/sources/2.0.2'))/'r8'
pkg=P('checks/r8-package.sha256').read_text().split('  ',1)
assert pkg[0]=='41e0fa02ca260f7799277398cbda44a3924d12d167120bf206eb025ba877ad77' and sha(P(pkg[1].strip()))==pkg[0]
a=P('checks/r8-source.log').read_text().splitlines()
assert len(a)==399 and all(s.endswith(': OK') for s in a)
print('r8 source verified',len(a), 'files. IPK verified',pkg[0])
pngs=list(csv.DictReader(open('checks/screenshots.tsv'),delimiter='\t'))
sets=Counter(r['group'] for r in pngs)
print('Gallery',sets)
assert len(pngs)==565
for r in pngs:
 f=P(r['file']);assert sha(f)==r['sha']
 if r['group']=='四步引导':
  assert sha(orig/'output/playwright/r8'/f.parent.name/f.name)==r['sha']
print('Gallery PNGs OK, original wizard PNGs matched')
stats=[]
for f in sorted(P('checks/vm/runs').glob('*/case.json')):
 c=json.loads(f.read_text());d=f.parent;fw=c['fw'];test=c['scenario'];out=P('output/playwright')/test/fw
 assert c['result']=='executed' and c['verified'] and c['variant']=='2.0.2-r8'
 assert c[fw]['exit']==c['browser']['exit']==0
 assert 'ipk: OK' in (d/fw/'clean.txt').read_text()
 info=(d/fw/'install.txt').read_text()
 assert 'Version: 2.0.2-8' in info
 if test not in ('active','retake'):assert (d/fw/'after.txt').read_text().splitlines()[0]==info.splitlines()[-1]
 logs=events(out/'ui.jsonl')
 assert any(e['id']=='complete' and e['value'] for e in logs)
 flags=[]
 for e in logs:
  evt=e['id']
  if evt.startswith('error.') or e.get('result')=='review':
   if test=='timing' and evt.endswith('equal'):assert e['value']==[True,True] and all('不能相同' in x[-1] for x in e['detail'])
   else:
    flags.append(evt)
    assert test=='forms' and fw=='is24'
  if test=='timing' and evt.endswith(('-typed','-valid','-blur')):assert e['value']==[False,False]
 if test in ('active','retake'):
  ids={e['id']:e['value'] for e in logs}
  assert ids['settled-guard']==ids['settled-monitor']=='monitor' and ids['api-available'] and ids['api-draft']
 if test=='extra':
  direct=[e for e in logs if e['id'].startswith('direct-')]
  assert len(direct)==26 and all(e['result']=='match' for e in direct)
  print('Argon direct click/tap checks',len(direct))
 stats.append([d.name,fw,test,c[fw]['exit'],c['browser']['exit'],len(list(out.glob('*.png'))),sum('/'+test+'/'+fw+'/' in r['file'] for r in pngs),str(len(flags))])
vm=events(P('checks/vm/logs/vm.jsonl'))
assert len(stats)==13 and vm[-1]['count']==0
print('Verified router-browser pairs',len(stats),Counter(v['event'] for v in vm),'remaining guests',vm[-1]['count'])
P('checks/cases.tsv').write_text('run\tsystem\ttest\trouter_exit\tbrowser_exit\tsource_pngs\tgallery_pngs\tsuperseded_driver_flags\n'+''.join('\t'.join(map(str,row))+'\n' for row in stats))
for p in list(P('checks').glob('*.tsv'))+[P('截图总览.html'),P('界面检查报告.html')]:
 assert not re.search('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',p.read_text(),re.I)
print('No UUID in index/report')
