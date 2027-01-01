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
import json,csv,sys,hashlib,re,collections
root=P('output/playwright')
def filehash(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(path):return [json.loads(row) for row in path.read_text().splitlines()]
sha,name=P('checks/candidate/SHA256SUMS').read_text().strip().split()
assert sha==filehash(P('checks/candidate')/name)
expected={(k,s) for k in ('is24','ow24') for s in ('forms','timing','dialogs','wizard','active','langs')}|{('is24','save')}
rows=[]
for f in sorted(P('r10/vm/runs').glob('*/case.json')):
 d=f.parent;case=json.loads(f.read_text());fw=case['fw'];suite=case['scenario']
 assert (fw,suite) in expected,(fw,suite)
 expected.remove((fw,suite))
 for k in [fw,'browser']:
  assert case[k]['exit']==0
  argv=case[k]['command']
  assert argv[argv.index('-nic')+1]=='none' and '-nodefaults' in argv
  devs=[argv[i+1] for i,it in enumerate(argv) if it=='-netdev']
  assert len(devs)==1 and devs[0].startswith('stream,') and 'addr.type=unix' in devs[0]
 assert case['variant']=='2.0.2-r10' and case['result']=='executed' and case['verified'],d
 raw=(d/fw/'clean.txt').read_text()
 assert name+': OK' in raw and '24.10.8' in raw
 install=(d/fw/'install.txt').read_text()
 assert 'Version: 2.0.2-10' in install and 'Not found' not in install
 assert filehash(P((_lab_root + '/sources/2.0.2/r10/src/package/root/www/luci-static/resources/proxy_guard_setup.js'))) in install
 baseline=install.splitlines()[-1]
 if (d/fw/'previous.txt').exists():
  old=(d/fw/'previous.txt').read_text()
  assert 'Version: 2.0.2-9' in old and old.splitlines()[-1]==baseline
 unchanged=(d/fw/'after.txt').read_text().splitlines()[0]==baseline
 if suite not in ['active','save']:assert unchanged
 path=root/suite/fw
 log=read(path/'ui.jsonl');data={e['id']:e['value'] for e in log if 'value' in e}
 assert data['complete'] and data['browser']=='158.0.8127.18'
 for e in log:
  if e['id']=='js-error':
   assert fw=='ow24' and 'uci/get' in e['value'] and 'Access denied' in e['value'] and e['detail'] in ('/cgi-bin/luci/','/cgi-bin/luci'),(suite,fw,e)
 assert not [e['id'] for e in log if (e.get('result')=='review' or e['id'].startswith(('error.','exception','driver-error','miss.')))],(fw,suite)
 if suite=='active':
  for width in ['1440','390']:
   assert data['uuid-copy-enabled-'+width] and data['uuid-copy-actual-'+width]
  for event,on in [('api-off-review',False),('api-draft-review',True),('guard-review',True)]:
   assert data['api-row-'+event]==['已启用' if on else ('已禁用' if fw=='is24' else '已关闭')]*2
  assert data['service-before-save']==dict(enabled=False,api=False)
  for tag in ('confirmed','restored'):
   assert data['service-'+tag]==dict(enabled=True,api=True,mode='monitor') and data['credential-ready-'+tag]
 if suite=='timing':
  assert data['native-layout']['layout']['aligned']
  assert all(data[w+'-days-inside'] for w in ('320','390','1440'))
  for w in ('390','1440'):
   assert data[w+'-selected']==7 and data[w+'-equal']==[True,True] and data[w+'-typed']==data[w+'-valid']==[False,False]
 if suite=='forms':
  for w in ('390','1440'):
   q=data[w+'-opened']
   assert q['clear'] and q['overflow']==0 and q['msg'][2]>0 and (q['msg'][1]+q['msg'][3]<q['mon'][1] or q['msg'][0]+q['msg'][2]<q['mon'][0])
 if suite=='langs':
  assert all(data['whole-words-'+w] for w in ('320','390','1440'))
  assert {e['value'][0] for e in log if e['id'].startswith('land-')}=={'en','ja','ru','fa'}
 png=list(path.glob('*.png'))
 assert png
 rows.append([d.name,fw,suite,len(png),len(log),round(case['finished']-case['started'],2),int(unchanged),case[fw]['exit'],case['browser']['exit']])
print('PASS',len(rows),'cases',sum(r[3] for r in rows),'png',sha)
print('Pending',sorted(expected))
if '--all' in sys.argv:
 assert not expected
 vm=read(P('r10/vm/logs/vm.jsonl'));counts=collections.Counter(e['event'] for e in vm)
 assert counts['boot']==counts['exited']==26 and all(e['count']<=8 for e in vm)
 started={e['pid'] for e in vm if e['event']=='boot'}
 exited={e['pid'] for e in vm if e['event']=='exited'}
 assert len(started)==26 and started==exited
 print('All 26 UI guest PIDs exited, concurrent guests at last UI event:',vm[-1]['count'])
 assert all(e['rc']==0 for e in vm if e['event']=='exited')
 records=list(csv.DictReader(open('checks/screenshots.tsv'),delimiter='\t'))
 assert len(records)==sum(r[3] for r in rows)
 for e in records:assert filehash(root/e['file'])==e['sha']
 for path in [root/'截图总览.html',*P('checks').glob('*.tsv')]:
  assert not re.search(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',path.read_text(),re.I),path
 print('PASS isolation, guest exits, screenshot hashes, gallery content')
P('checks/cases.tsv').write_text('run\ttheme\tsuite\timages\tevents\tseconds\tconfig_same\trouter_exit\tbrowser_exit\n'+''.join('\t'.join(map(str,r))+'\n' for r in rows))
