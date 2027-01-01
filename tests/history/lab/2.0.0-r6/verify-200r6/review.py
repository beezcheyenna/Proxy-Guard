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
import sys,re,json,hashlib,collections,struct
def get(d,name):
 p=d/(name+'.jsonl')
 return [json.loads(x) for x in p.read_text().splitlines() if x] if p.is_file()else[]
def frames(f):
 count=0
 with f.open('rb')as h:
  assert struct.unpack('<IHHIIII',h.read(24))==(0xa1b2c3d4,2,4,0,0,128,1)
  while b:=h.read(16):
   t,us,a,l=struct.unpack('<IIII',b)
   assert a==min(128,l)and len(h.read(a))==a
   count+=1
 return count
for lab in sys.argv[1:]:
 result=[]
 for p in sorted((P('records')/lab).glob('*.log')):
  m=re.search(r'\d{4}-\d{6}-[a-z]{2}\d{2}-\w+-[\w-]+-[\da-f]{8}',p.read_text())
  if not m:continue
  key=m[0];folder=P('runs')/key;case=json.load(open(folder/'case.json'))
  fw=case['fw'];d=folder/fw/'evidence';u=folder/'browser/evidence'
  if case['result']!='executed':
   print(key,case['result'],str(case.get('error',''))[:200]);continue
  row={'run':key,'scenario':case['scenario'],'firmware':fw,'duration_s':round(case[fw]['stopped']-case['started'],2)}
  result.append(row)
  for kind in [fw]+(['browser']if 'browser'in case else[]):
   vm=case[kind]
   assert vm['exit']==0 and vm['command'][vm['command'].index('-nic')+1]=='none'
   for i,s in enumerate(vm['command']):
    if s=='-netdev':assert vm['command'][i+1].startswith('stream,') and 'addr.type=unix'in vm['command'][i+1]
  packages={k:h for k,h in case['kit'].items()if k.endswith(('.ipk','.apk'))}
  assert len(packages)==1
  pkg,sha=next(iter(packages.items()))
  row.update(package=pkg,sha256=sha)
  repo=P((_lab_root + '/tmp/lab-base/opt'))/('fixr5qa'if lab=='base5'else 'fixr6qa')
  assert hashlib.sha256((repo/'bundles'/pkg).read_bytes()).hexdigest()==sha
  checks=get(d,'checks')
  row.update(checks=len(checks),review=[x for x in checks if x.get('result')!='ok'])
  if case['scenario']=='units':
   units=(d/'units.log').read_text()
   row.update(assertion_lines=units.count('PASS'),done='UNITS-COMPLETE' in units,guard='PASS 50 rule-reload cases' in units)
   assert row['done'] and row['guard']
  else:
   streams=get(d,'pcap-exit')
   row.update(recording=streams,logger_errors=get(d,'logger-errors'),trace=get(d,'trace'))
   if streams:
    for iface,n in streams[-1]['recorded'].items():assert frames(d/(iface+'.pcap'))==n
  if u.is_dir():
   ui=get(u,'ui')
   row.update(ui_checks=sum('result'in e for e in ui),screen_count=len(list(u.glob('*.png'))),ui_review=[e for e in ui if e.get('result')=='review'or e['id']in ('driver-error','js-error')],complete=any(e['id']=='complete' for e in ui))
   if case['scenario']=='ui-listproof':
    snaps=get(d,'lists-uci')
    row['uci']=[r['fields']for r in snaps]
    for item in row['uci']:
     for name in ['proxy_ports','dns_ports']:
      v=item.get(name,[])
      for x in (v if isinstance(v,list)else [v]):
       assert re.fullmatch('[0-9]+',x)and 1<=int(x)<=65535,(key,name,x)
   if case['scenario']=='ui-swap4':
    panels=[e['value'] for e in ui if e['id']=='swap4.sample']
    rpc=[e['value']for e in ui if e['id']=='rpc-state']
    bad=[e for e in panels if e.get('mode')=='web' and re.search('Failed|失败',e.get('latest',''))]
    first=[e for e in panels if e.get('mode')=='web'][:2]
    new=[e for e in rpc if e.get('mode')=='web']
    checks=get(d,'ui4-state')
    row.update(frames=len(panels),first_web=first,rpc_samples=len(rpc),router_samples=len(checks),old_failure_in_web=bad,web_awaiting=sum(not e.get('last')for e in new),rpc_old_failure=sum(1 for e in new if e.get('success')==False),guest_old_failure=sum(1 for e in checks if e.get('check_mode')=='web'and e.get('last_connectivity_ok')==False),modes=get(d,'ui4-modes'))
  print(key,'checks',row.get('checks'),len(row['review']),'captured',len(row.get('recording',[])),'log_errors',len(row.get('logger_errors',[])),'ui',row.get('ui_checks'),len(row.get('ui_review',[])),row.get('complete'))
  for item in (row.get('ui_review',[])+row['review'])[:3]:print(str(item)[:170])
  if 'uci'in row:print(str(row['uci'])[:245])
  if 'frames'in row:print('frames',row['frames'],'stale',len(row['old_failure_in_web']),row['rpc_old_failure'],row['guest_old_failure'],'waiting',row['web_awaiting'],str(row['first_web'])[:170])
 if len(result):P('analysis',lab+'.json').write_text(json.dumps(result,ensure_ascii=False,indent=1)+'\n')
