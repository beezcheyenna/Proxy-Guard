if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,csv,collections,json
from pathlib import Path
from itertools import groupby
root=Path('.')
analysis=root/'analysis'
snapshots=[json.load(p.open())for p in (root/'runs').glob('*/case.json')]
assert len(snapshots)==12,len(snapshots)
processes=[];runs=[];phase_terms=[];done=collections.Counter()
for c in snapshots:
 assert c['result']=='executed'
 for name in (c['fw'],'browser'):
  if name not in c:continue
  vm=c[name];args=vm['command']
  assert vm['exit']==0 and args[args.index('-nic')+1]=='none'
  assert all(args[i+1].startswith('stream,')and 'addr.type=unix'in args[i+1] for i,v in enumerate(args)if v=='-netdev')
  processes.append((vm.get('started',vm.get('start',c['started'])),1))
  processes.append((vm['stopped'],-1))
for k in ('base5','timer6','ports6','swap6','units6','controls6'):
 data=json.load(open(analysis/(k+'.json')))
 assert len(data)==2
 for obj in data:
  d=root/'runs'/obj['run'];g=d/obj['firmware']/'evidence'
  done[obj['scenario']]+=1
  assert not obj['review'],(obj['run'],obj['review'])
  if k!='units6':
   assert obj['recording'] and not obj['logger_errors']
   assert obj['trace'][-1]['threads_alive']==0
   # Packet loss attribution at the schedule boundary needs complete captures.
   # UI acceptance uses browser, RPC and UCI records; keep ancillary socket drops visible.
   if obj['scenario']=='schedule4':assert not obj['recording'][0]['dropped']
  else:assert obj['done']and obj['guard']
  counts={'capture_drops':sum(v['dropped'] for v in obj.get('recording',[]))}
  if k in ('ports6','swap6'):
   assert obj['complete']
   s=[json.loads(l) for l in (d/'browser/evidence/ui.jsonl').open()]
   ix=next(i for i,v in enumerate(s)if v['id'].startswith('land-'))
   alerts=[v for v in s[:ix] if v['id'] in ('js-error','http')]
   issues=[v for v in s[ix:] if v['id']in ('js-error','driver-error','http')]
   assert not issues and not [v for v in s if v.get('result')=='review']
   counts['login_before_view']=[str(v['value']).split('\n')[0]for v in alerts]
   counts['view_errors']=len(issues)
   if k=='ports6':
    keep=obj['uci'][-1]
    assert keep['enabled']=='0'and '1'in keep['proxy_ports']and '65535'in keep['dns_ports']
    assert obj['ui_checks']==26
   if k=='swap6':
    assert obj['web_awaiting'] and not obj['old_failure_in_web'] and not obj['guest_old_failure']and not obj['rpc_old_failure']
    assert [v['mode']for v in obj['modes']]==['public','web','public'],obj['modes']
    assert obj['ui_checks']==9
    panels=[v['value']for v in s if v['id']=='swap4.sample']
    states=[(p['mode'],p['latest'].split(' · ')[0]) for p in panels]
    changes=[x for x,_ in groupby(states)]
    assert len(changes)>=6 and changes[2]in [('web','尚无已完成的检测'),('web','No completed checks yet')] and changes[4]in [('public','尚无已完成的检测'),('public','No completed checks yet')]
    counts['changes']=changes
  runs.append(dict(run=obj['run'],label=k,sha256=obj['sha256'],exits=0,checks=obj['checks'],ui=obj.get('ui_checks'),samples=obj.get('frames'),extra=counts))
 if k in ('timer6','controls6'):
  for z in json.load(open(analysis/(k+'-edge-summary.json'))):
   assert not z['within_received']and z['within']>400 and not z['late_egress']
   assert z['in_window']==len(z['prior_arrivals_after_start'])
   assert all(t[4] is not None and t[4]<0 for t in z['prior_arrivals_after_start'])
   assert all([s['received'] for s in seq] in ([True],[False,True]) for seq in z['segments'].values())
   if 'fault'in z:
    assert z['fault']['http_503']>0 and not z['fault']['arrivals_post_until_fault_end']
   phase_terms.append(z)
peak=running=0
for _,inc in sorted(processes):
 running+=inc;peak=max(peak,running)
assert running==0 and peak<=2
meta=dict(runs=runs,vm_count=len(processes)//2,vm_peak=peak,scenarios=dict(done),schedule=phase_terms)
(analysis/'verified.json').write_text(json.dumps(meta,ensure_ascii=False,indent=1)+'\n')
print('verified',len(runs),len(processes)//2,'VMs, peak',peak,dict(done))
