if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,json,collections as C,hashlib,sys,re
from pathlib import Path as P
R=P(os.environ['R'])
assert R.name.startswith('pg-resume-') and R==R.resolve()
def load(p):return json.loads(p.read_text())
def lines(p):return list(map(json.loads,p.open()))
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def snapshot(base,ds):
 src={str(p.relative_to(base)):sha(p)for d in ds for p in sorted((base/d).rglob('*'))if p.is_file()and p.name!='.DS_Store'and'__pycache__'not in p.parts}
 return hashlib.sha256(''.join(k+v for k,v in src.items()).encode()).hexdigest(),src
pkg,pp=snapshot(R/'src6',['package'])
full,fp=snapshot(R/'src6',['package','tests'])
assert pkg=='370bab8588250298d215fcb9fb080c0febc42a07a129475cc189e4ea33c1a22b'
assert full=='f1103d5514ecdbd3e8b6e0e62aa34b22dcbb9a03d1f5bc68da4d1f8041b3ee9c'
assert snapshot(R/'src3',['package'])[0]==snapshot(R/'src4',['package'])[0]
r=dict(base='a7947e83295b351b63e63dbc71976c0f40b8efd0',branch='1.0.3-dev',
  initial_sha256='d9012c820a4c284fb097598198302c8959fabe563b34d81576f62d72ba5e61f7',package_sha256=pkg,full_sha256=full,
  files=fp,versions={'24':'1.0.2-3 + source overlay','25':'1.0.2-r3 + source overlay'},baseline=[],snapshots={},checks={},guests=[],runs={})
for v in (1,2,3,5,6):
 x=load(R/f'c{v}/source.json')
 r['snapshots'][f'c{v}']={'sha256':x['sha'],'changes':x['diff']}
for p in [R,R/'c1',R/'c2',R/'c3',R/'c5',R/'c6']:
 for m in sorted((p/'artifacts').glob('**/manifest.json')):
  a=load(m)
  if 'id' not in a:continue
  path=str(m.parent.relative_to(R))
  stat={key:a.get(key) for key in ['id','fw','ok','status','stopped','powered_off','alternate_kernel','kernel_hash','scenario_rc','test_rc','kvm','error','failure_phase']}
  stat['path']=path
  r['guests'].append(stat)
  if p.name not in ('c3','c5','c6'):continue
  stat['stage']=p.name
  d=m.parent; ev=d/'evidence'
  if (d/'assertions.json').exists():
   units=load(d/'assertions.json')
   r['checks'][p.name+'-'+a['fw']]=dict(count=len(units),failed=[t['file']for t in units if t['status']],path=path)
  if (d/'identity.txt').exists():
   stat['release']=(d/'identity.txt').read_text().splitlines()[:2]
  if a.get('test')=='client_guard':
   stat.update(client=a['combo'],mode=a['mode'])
   stat['integration']=('PASS COMPLETE_REAL_CLIENT_INTEGRATION '+a['combo'] in (ev/'test.log').read_text()) if (ev/'test.log').exists() else False
  if not ev.is_dir():continue
  if (ev/'log-gap-wire.jsonl').is_file():
   stat['forwarding']={row['phase']:row['results']for row in lines(ev/'log-gap-wire.jsonl')}
  if (ev/'udp-retry.json').exists():stat['probes']=load(ev/'udp-retry.json')['probes']
  if (ev/'udp-status.jsonl').exists():
   stat['state_checks']={s['tag']:(s['enforcement'],s['probe']) for s in lines(ev/'udp-status.jsonl')}
  if (ev/'resume-rounds.json').exists():stat['cycles']=load(ev/'resume-rounds.json')
  if (ev/'summary.json').exists():
   z=load(ev/'summary.json').get('result',{})
   if z.get('suspended') and (ev/'streams.jsonl').exists():
    post=z['post'];base=post['t']+post['boottime']-post['monotonic']
    streams=[y for g in lines(ev/'streams.jsonl')for y in g if y[0]>base-.25]
    allup=[v['recorded_uptime'] for v in lines(ev/'final/events.jsonl') if v['event']=='healthy' and v['recorded_uptime']>base-.25]
    allow=[v['recorded_uptime'] for v in lines(ev/'final/fast-events.jsonl') if v['event']=='fast_restored' and v['recorded_uptime']>base-.25]
    def window(stamp):
     t=min(stamp) if stamp else base
     w=[y for y in streams if y[0]<t]
     return dict(n=len(w),passed=sum(1 for y in w if y[2]),by_type=C.Counter(y[1]for y in w if y[2]))
    stat['wire']=dict(slept=round(z['delta_boottime']-z['delta_monotonic'],3),boot=round(base,3),start=streams[0][0],health=allup,restored=allow,before_probe=window(allup),before_allow=window(allow),
       first_ok=next((y[0] for y in streams if y[2]),None),direct=sum(v for k,v in z['delta'].items()if k.startswith('pgwan1')),restart=z.get('restart'),stop=z.get('stopped'))
  if (ev/'cursor.jsonl').exists():
   cur=lines(ev/'cursor.jsonl')
   stat['cursors']={'n':len(cur),'kinds':list(dict.fromkeys(y['kind']for y in cur)), 'rebased':sum(bool(y['clock_rebased'])for y in cur),'errors':sum(bool(y['clock_error'])for y in cur)}
  if 'restart' in a['id'] and (ev/'final/fast.json').exists():
   stat['last_cursor']={k:v for k,v in load(ev/'final/fast.json').get('log_cursor',{}).items()if k in ['kind','pending','clock_rebased','clock_error','event_time','recent']}
  if (ev/'ena.jsonl').exists() and (ev/'ena-after-live.json').exists():
   rows=lines(ev/'ena.jsonl')
   ver={k:load(ev/f'ena-{k}-live.json')for k in ['before','after']}
   stat['ports']=dict(samples=len(rows),retry_ok=sum(x[1]and x[3]>=1 for x in rows),lost=sum(not x[1]for x in rows),gates={k:[v.get('enforcement'),v.get('permit',{}).get('counters')] for k,v in ver.items()})
  if (ev/'fast-samples.jsonl').is_file():
   samples=lines(ev/'fast-samples.jsonl')
   fds=lines(ev/'fds.jsonl')
   stat['samples']=dict(total=len(samples),held=sum(1 for s in samples if s['holding']),trips=sorted({s['trip']for s in samples}),
    duplicated=[s['updated_uptime'] for s in samples if any(len(set(ids.split(',')))!=len(ids.split(','))for ids in s['identities'].values())],
    max_fd={k:max(z[2]for z in fds if z[1]==k)for k in set(z[1]for z in fds)},limit_errors=(ev/'relay-events.log').read_text().lower().count('too many open files')if(ev/'relay-events.log').exists()else 0)
  r['runs'][a['id']]=stat
(R/'evidence.json').write_text(json.dumps(r,ensure_ascii=False,indent=2)+'\n')
print('guests',len(r['guests']),'units',r['checks'])
for k,z in r['runs'].items():
 if not z['ok']:print(k,'not complete',z.get('error'))
 if 'wire'in z:
  a=z['wire'];print(k,z['ok'],a['slept'],a['before_probe']['passed'],'/',a['before_probe']['n'],a['before_allow']['passed'],'/',a['before_allow']['n'],'direct',a['direct'],'first delay',round(a['first_ok']-a['boot'],3) if a['first_ok'] else None)
 if 'ports'in z:print(k,str(z['ports'])[:115])
 if 'integration'in z:print(k,z['integration'])

