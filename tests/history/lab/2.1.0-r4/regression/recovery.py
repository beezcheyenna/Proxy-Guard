if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,csv,collections,hashlib
from collections import Counter
R=P('report')
def write(name,l):
 if not l:return
 with (R/name).open('w') as f:
  w=csv.DictWriter(f,fieldnames=l[0].keys(),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(l)
def rows(name):
 f=d/(name+'.jsonl');return list(map(json.loads,f.read_text().splitlines())) if f.exists() else []
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
events=[]; checks=[]; trials=[];reboot=[];observed=set()
for group in ['before','after','boots','stress27','policy27','strict27','extra27']:
 for p in sorted(P(group,'runs').glob('*/case.json')):
  c=json.loads(p.read_text());v=c['variant'];fw=c['fw'];scenario=c['scenario'];key=p.parent.name[-8:];path=p.parent/fw;d=path/'evidence'
  if c['result']!='executed':continue
  assert c['verified'] and c['experiment']
  assert c['ipk']==(P('vm/prev' if v=='2.1.0-r1' else 'candidate')/'SHA256SUMS').read_text().split()[0]
  injection=rows('injection')
  if injection and not injection[0]['ok']:continue
  inj=injection[0] if injection else None
  if inj:assert inj['stat']=='T' and inj['request']
  obs=rows('watch');prog=rows('progress');results=rows('result')
  assert results
  if group=='boots':
   ids=[digest(path/('boot-'+str(i)+'.txt')) for i in range(4)]
   assert len(set(ids))==c['distinct_boots']==len(results)==4
   assert all(x not in observed for x in ids)
   observed.update(ids)
   assert all(x['key']=='reboot-'+str(n) for n,x in enumerate(results))
  for idx,r in enumerate(results):
   stage=r['key'];s=r['state'];enforcement=s['enforcement']
   is_stop=stage.endswith('-stop')
   blocked=is_stop or (inj and stage=='on-restart' and group=='before')
   expected=['silent']*4 if blocked else (['proxy']*4 if scenario.startswith('tproxy') else ['proxy']*2+['direct']*2)
   ok=r['paths']==expected and enforcement==('blocked' if blocked else 'allowing') and (is_stop or r['socks']=='echo')
   timeline=[x for x in obs if x['label']==stage]
   allow=[x['dt']for x in timeline if x['state']['enforcement']=='allowing' and not x['state']['stale']]
   row=dict(id=key,firmware=fw,version=v,group=group,client=c['client'],mode=scenario,delayed=inj['kind'] if inj else '',stage=stage,status=enforcement,block_reasons=','.join(s['block_reasons']or[]),socks=r['socks'],tcp4=r['paths'][0],udp4=r['paths'][1],tcp6=r['paths'][2],udp6=r['paths'][3],first_allow_s=round(min(allow),3)if allow else None,observed_s=round(timeline[-1]['dt'],3) if timeline else None,ok=ok)
   events.append(row)
   if not ok:print('REVIEW',key,stage,r['paths'],enforcement,row['block_reasons'])
   if group=='boots':
    reboot.append(dict(**row,boot_id_sha=ids[idx],phase='before' if idx==0 else 'reboot',sample_uptime_s=round(r['t'],2)))
   if inj and stage=='on-restart':
    before=[x for x in prog if x['label']=='pre-enabled'][-1]
    now=[x for x in prog if x['label']==stage][-1]
    assert before['files']['pw-watch-request']!=now['files']['pw-watch-request']
    old=any(z[0]==inj['pid'] for z in now['procs'])
    assert old==(group=='before'),(c.get('variant'),key,old)
    if old:assert not allow and row['observed_s']>=43 and 'passwall_path' in s['block_reasons']
    else:assert now['ready'] and allow
    checks.append(dict(**row,stopped_child=True,old_child_present=old,ready=now['ready']))
  trials.append((group,fw,c['client'],key,len(results)))
write('recovery-stages.tsv',events);write('boot-recovery.tsv',reboot);write('stalled-task.tsv',checks)
print('scenario counts',dict(Counter(x[0]for x in trials)),'stages',len(events),'issues',sum(not r['ok'] for r in events))
print('task',[(r['version'],r['delayed'],r['status'],r['first_allow_s'],r['observed_s']) for r in checks])
print('actual reboots',[(r['version'],r['client'],r['stage'],r['first_allow_s'])for r in reboot if r['phase']=='reboot'])
if '--final'in sys.argv:
 assert all(r['ok'] for r in events)
 assert len(checks)==2 and len(reboot)>=8
 assert {(r['version'],r['client'])for r in reboot}>={('2.1.0-r4','pwxr'),('2.1.0-r4','pwsr')}
 assert sum(r['group']=='stress27' and 'restart' in r['stage'] and (r['stage']=='on-restart' or r['stage'].removeprefix('restart-').isdigit())for r in events)>=20
 assert sum(r['group']=='policy27' for r in events)>=10
