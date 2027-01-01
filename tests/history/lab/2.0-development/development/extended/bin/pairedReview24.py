if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')



with (dest/'concurrent-runs.csv').open(encoding='utf-8-sig')as f:parents=list(csv.DictReader(f))
assert len(parents)==36
base=o/'concurrent24'
if not base.exists():base=o
heads={'ref1':'repaired_1x','v7':'previous_native','v14':'optimized_2'}
partial=bool(os.getenv('INTERIM'))
def lines(f):return [json.loads(x)for x in f.read_bytes().splitlines() if x]
observed=set();matched=collections.defaultdict(set);rows=[];windows=[];state=collections.Counter();alerts=[]
for group in sorted(o.glob('paired-paired24*')):
 name=group.name.removeprefix('paired-')
 assert re.fullmatch('paired24[a-z]+',name)
 trace=w/'logs'/('during-'+name+'-v14.jsonl')
 qemu=[len(json.loads(z)['q'])for z in trace.open('rb')if z.endswith(b'\n')]
 for f in sorted(group.glob('*/*/*/manifest.json')):
  d=f.parent;e=d/'evidence';m=read(f);p=d.parents[1].name;mode=d.parent.name
  if partial and not m.get('stopped'):continue
  fw=m['fw'];cpu=m['cpu'];key=(name,fw,mode,cpu)
  assert m.get('stopped')and m['kvm']['enabled'] and m['command'][m['command'].index('-nic')+1]=='none'
  assert p in heads and p not in matched[key] and m['id']==d.name and m['role']=='repeat'+str(cpu)
  matched[key].add(p)
  source=[r for r in parents if r['profile']==heads[p]and r['firmware']==fw and r['mode']==mode and int(r['vcpus'])==cpu]
  assert source and all(r['run']!=d.name for r in source)
  source_files=[base/r['batch']/p/mode/r['run']/'evidence'for r in source]
  guest_complete=m.get('ok')==True and m.get('powered_off')and m['status']==0 and not any(m.get(k)for k in ('error','capture_error','end_error','export_error'))
  if guest_complete:
   for file in ('bench.py','repeat.py','pw.py'):
    assert any((x/file).exists()and sha(x/file)==sha(e/file)for x in source_files)
  metrics=lines(e/'metrics.jsonl') if (e/'metrics.jsonl').exists()else []
  wire=lines(e/'log-gap-wire.jsonl')if(e/'log-gap-wire.jsonl').exists()else []
  ok=all(r['expected']and r['results']=={'4-tcp':True,'4-udp':True,'6-tcp':True,'6-udp':True}for r in wire)and len(wire)==4
  names=[v['tag']for v in metrics]
  full=len(names)==10 and set(names)==set(k+str(i)for k in ['disabled','stopped','web','public','lite']for i in (0,1))
  issues=0
  for x in metrics:
   state=x['tag'][:-1];expected_s=20 if state=='stopped'else 60 if cpu==2 else 35 if state=='disabled'else 36
   stable=not x['held']and not x['unstable']and x['samples']==expected_s+1 and expected_s-.01<=x['seconds']<expected_s+2
   if state in ('web','public','lite'):stable=stable and x['ok']==x['samples']and x['modes']==['public'if state=='public'else'web']and x['pids'][1]>x['pids'][0]
   elif state=='disabled':stable=stable and x['phases']==['disabled']and x['ok']==0
   issues+=int(not stable)
   windows.append(dict(group=name,run=m['id'],profile=heads[p],mode=mode,vcpus=cpu,firmware=fw,state=state,tag=x['tag'],samples=x['samples'],seconds=round(x['seconds'],6),held_samples=x['held'],unstable_count=len(x['unstable']),one_cpu_pct=x['pg'],rss_sum_kib=x['rss'],meets_criteria=stable))
  accepted=bool(guest_complete and ok and full and not issues)
  if accepted:observed.add((fw,mode,cpu,p))
  else:alerts.append(m['id'])
  rows.append(dict(group=name,firmware=fw,mode=mode,vcpus=cpu,profile=heads[p],run=m['id'],guest_finished=bool(guest_complete),checks_accepted=accepted,wire_verified=ok,flows_successful=sum(sum(v['results'].values())for v in wire),flows_attempted=4*len(wire),recorded_windows=len(names),irregular_windows=issues,held_samples=sum(z['held']for z in metrics),qemu_median=statistics.median(qemu),qemu_max=max(qemu),benchmark_sha256=sha(e/'bench.py')if(e/'bench.py').is_file()else None,results_sha256=sha(e/'metrics.jsonl')if metrics else None,manifest_sha256=sha(f)))
verified={}
for k,v in matched.items():
 if len(v)<3:continue
 sel=[r for r in rows if (r['group'],r['firmware'],r['mode'],r['vcpus'])==k]
 assert len(sel)==3
 verified['-'.join(map(str,k))]=all(r['checks_accepted']for r in sel)
print('new comparison',len(rows),verified,'reviews',alerts)
if not partial:
 assert all(v==set(heads)for v in matched.values())
 assert rows and windows
 table('side-by-side-windows',windows);table('side-by-side-trials',rows)
 save('side-by-side-results',dict(guests=len(rows),accepted=sum(v['checks_accepted']for v in rows),group_results=verified,unsuccessful=alerts,windows=len(windows),samples=sum(v['samples']for v in windows),flow_attempts=sum(v['flows_attempted']for v in rows),successes=sum(v['flows_successful']for v in rows),scope='Ancillary concurrent retests with one firmware and three versions per group. The original measurements and these retests are kept separate.'))
