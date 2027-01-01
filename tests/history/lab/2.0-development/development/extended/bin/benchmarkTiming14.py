if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
import collections,statistics as st,itertools
counts={'ref1':97,'v7':101,'v14':102}
matrix=[];script=collections.defaultdict(set)
jsonl=lambda f:[json.loads(l)for l in f.read_bytes().splitlines()]
digest=lambda x:hashlib.sha256(x).hexdigest()
for batch in ('perf-data','perf-r2','perf-r3'):
 for manifest in sorted((o/batch).glob('**/manifest.json')):
  m=read(manifest)
  if os.environ.get('INTERIM') and not m.get('stopped'):continue
  d=manifest.parent/'evidence'
  p=manifest.parents[2].name;mode=manifest.parents[1].name
  assert m['ok'] and m['stopped'] and m['powered_off']and m['status']==0
  assert mode in ('quiet','bench')and p in counts and (not mode=='quiet' or m['cpu']==2)
  body=(d/'bench.py').read_bytes();count=b'len(fs)==%d'%counts[p]
  assert body.count(count)==1
  script[mode].add(digest(body.replace(count,b'len(fs)==EXPECTED')))
  script['protocol'].add(sha(d/'pw.py'))
  script['workload'].add(sha(d/'repeat.py'))
  z=jsonl(d/'stops.jsonl');assert len(z)==2 and all(x['poll_s']==.2 and 0<=x['confirmed_in']<20.5 for x in z)
  ev=jsonl(d/'events.jsonl');assert [t['event']for t in ev]==['client-active','config-accepted','baseline-ready']
  assert ev[2]['phase']=='healthy'
  gap=jsonl(d/'log-gap-wire.jsonl')
  assert [s['phase']for s in gap]==['initial','after-web','after-public','after-lite']
  assert all(t['expected'] and t['results']=={'4-tcp':True,'4-udp':True,'6-tcp':True,'6-udp':True} for t in gap)
  assert ev[0]['t']<ev[1]['t']<gap[0]['started']<gap[0]['finished']<=ev[2]['t']<gap[1]['started']
  elapsed=ev[2]['t']-ev[0]['t']
  assert abs((ev[2]['wall']-ev[0]['wall'])-elapsed)<.2
  row=dict(batch=batch,profile=p,kind=mode,firmware=m['fw'],vcpu=m['cpu'],run=m['id'],client_active_to_config_s=round(ev[1]['t']-ev[0]['t'],5),config_to_ready_s=round(ev[2]['t']-ev[1]['t'],5),additional_wait_after_stop_return_a_s=round(z[0]['confirmed_in'],5),additional_wait_after_stop_return_b_s=round(z[1]['confirmed_in'],5),checks=16,initial_four_channel_check_s=round(gap[0]['finished']-gap[0]['started'],5),events_sha256=sha(d/'events.jsonl'),wire_sha256=sha(d/'log-gap-wire.jsonl'),stops_sha256=sha(d/'stops.jsonl'),bench_sha256=sha(d/'bench.py'))
  matrix.append(row)
assert all(len(v)==1 for v in script.values()),{k:len(v)for k,v in script.items()}
print('equivalent per mode apart from manifest counts',len(matrix),'timing records')
if os.environ.get('INTERIM'):exit()
assert len(matrix)==36 and set(script)=={'protocol','workload','quiet','bench'}
assert {r['run'] for r in matrix}=={r['run']for r in csvs('cpu-audit')}
table('timing-records',matrix)
quiet=[r for r in matrix if r['kind']=='quiet']
summary=[]
keys=['client_active_to_config_s','config_to_ready_s','initial_four_channel_check_s']
def bucket(key,rows):
 vals=[r[key] for r in rows]
 return [round(fn(vals),5)for fn in (min,st.median,max)]
for profile in counts:
 z=[a for a in quiet if a['profile']==profile]
 assert len(z)==6 and len(set((e['batch'],e['firmware'])for e in z))==6
 r=dict(profile=profile,guests=len(z),firmware_images=2,batches=3)
 for key in keys:
  for label,value in zip(('min','median','max'),bucket(key,z)):r[label+'_'+key]=value
 summary.append(r)
table('timing-summary',summary)
controls=[]
for batch,fw in itertools.product(('perf-data','perf-r2','perf-r3'),('ow24','ow25')):
 trio={r['profile']:r for r in quiet if r['batch']==batch and r['firmware']==fw}
 assert set(trio)==set(counts)
 a,b=trio['ref1'],trio['v14']
 controls.append(dict(batch=batch,firmware=fw,baseline=a['run'],release=b['run'],config_to_ready_delta_s=round(b['config_to_ready_s']-a['config_to_ready_s'],5)))
table('timing-paired',controls)
save('timing-audit',dict(script_sha256={k:next(iter(v))for k,v in script.items()},normalization='Only installed file count normalized in each benchmark mode. Every file is verified by its own digest in each guest.',config_to_ready='From configured fixture to health confirmation, including a further configuration application, readiness polling at 0.55 s, four-channel check and rule inspection. Not boot time or outage length.',additional_wait='Observed only after the stop command returned, using 0.2 s polling. Not total stop duration.',guests=len(matrix),checks=sum(r['checks']for r in matrix),settled_guests=len(quiet),settled_pairs=len(controls),settled_pairs_faster=sum(r['config_to_ready_delta_s']<0 for r in controls)))
print('config to ready medians',[(r['profile'],r['median_config_to_ready_s'])for r in summary])
