if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,csv,json,sys,os,collections,math,statistics
q=P.cwd()
out=q/'proof'
out.mkdir(exist_ok=True)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def load(p):return json.loads(p.read_text())
def rows(p):
 if p.exists():
  for line in p.read_text().splitlines():
   if line.strip():yield json.loads(line)
def table(p,items):
 if not items:return
 with (out/p).open('w') as f:
  w=csv.DictWriter(f,fieldnames=list(items[0]),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(items)
def group(d):return d.parent.name[-8:]
stock='8fa64fa3e44b644eaf585f3790c19500daca876917953e0440909d4a8b1470a4'
mod='a6f76bc614d1a981ba40d69662e40de1ce1ad82842a2cddd03e29971e63d6d6b'
assert sha(next(P('candidate').glob('*.ipk')))==stock
fields='tgid tid reason busy urgent ok nsend prev0 prev1 poll0 requested poll1 status0 status1 trigger mutex unlock locked send0 send1 ack done last_scan since sched'.split()
def delta(ns):return round(ns/1000000,6)
def classify(lo,hi):
 if lo>40:return 'over'
 elif hi<=40:return 'within'
 else:return 'unknown'
def summarize_raw(srcs):
 for f in sorted(srcs):
  if not f.stat().st_size:continue
  z=load(f);d=f.parent;c=d.parents[1];case=load(c/'case.json')
  trial=f.name[:-len('-measure.json')]; kind=trial.split('-')[-1]
  mode=case['script']; fw=case['fw']; vm=c.name[-8:]
  profile=case.get('test_variant','stock')
  if mode.startswith('checkNiceBase'):assert profile=='quick';profile='qbase'
  assert case['ipk']==stock
  time=z['kill_ns'];pid=z['pid'];a=z['paths']
  assert set(a)==set(('tcp4','udp4','tcp6','udp6'))
  assert all(v['sent']-v['last']>12 and v['end_tx']>z['flush_ns']+130000000 for v in a.values())
  ts=d/(trial+'-timeline.tsv')
  e=z['exit_ns']; v=e
  if ts.exists():
   first=ts.open().readline().split()
   if first and int(first[6]): v=min(v,int(first[6]))
  data=[r for r in rows(d/'after.jsonl') if r.get('trial',r['kind'])==trial]
  if not data:continue
  assert len(data)==1
  aft=data[0];assert aft['holding'] and aft['trip']>aft['old'] and aft['rc']==0 and aft['last'][kind] and 'br-lan' not in aft['gate'] and 'service_ifaces' in aft['gate']
  def rel(ns):return delta(ns-time) if ns else None
  lo=rel(max(q['last_tx']for q in a.values()));hi=rel(max(q['first_missing_tx'] for q in a.values()))
  unlock=next((r['ns']for r in rows(d/'contention.jsonl')if r['action']=='unlocked'and r['target']==pid),None)
  if 'lock' in case['scenario']:assert unlock and unlock>z['flush_ns']
  cpu=next((x for x in rows(d/'cpu.jsonl')if x.get('trial')==trial),{})
  jobs=cpu.get('jobs',0)
  if jobs:
   assert jobs==len(cpu['info']) and all(float(r.split()[0])<time/1e9<float(r.split()[1]) and 'True' in r for r in cpu['info'])
  sub='lock' if unlock else 'load' if jobs else 'idle'
  label=sub+'-'+kind
  records=[]
  if 'observer' in z:
   p=d/f'obs-{pid}.tsv'
   assert z['raised']<time<z['lowered']
   records=list(csv.DictReader(p.open(),delimiter='\t'))
  def firstmark(test):return next((rel(int(r['end'])) for r in records if int(r['start'])>=time and test(r)),None)
  pending=firstmark(lambda r:int(r.get('pending',0))&256)
  prior=[r for r in records if int(r['start'])<=time and r['state']!='-']
  after=[r for r in records if int(r['start'])>time and r['state']!='-' and (not z.get('mark_ns') or int(r['end'])<=z['mark_ns'])]
  before=prior[-1] if prior else None; mark=after[-1] if after else None
  waited=delta(int(mark['wait'])-int(before['wait'])) if before and mark else None
  kindof='filled' if records else 'original'
  row=dict(vm=vm,fw=fw,script=mode,code=profile,probe=kindof,case=label,trial=trial,pid=pid,cpu=jobs,
       signal_end=rel(z['signal_done_ns']),pending=pending,no_exit_flag=rel(z.get('not_yet_ns')),exit_flag=rel(z.get('mark_ns')),gone=rel(z.get('gone_ns')),runnable_wait=waited,
       last_pidfd_unready=rel(z['last_live_ns']),pidfd=rel(v),pidfd_primary=rel(e),notify=rel(z['flush_ns']),
       last_pass=lo,cutoff=hi,gap=round(hi-lo,6),result=classify(lo,hi),external_unlock=rel(unlock),late=round(hi-rel(v),6),
       trigger_hint=aft['lease'].get('source',''),holes=sum(x['holes'] for x in a.values()),hash=sha(f))
  for name,cr in a.items():
   row[name+'_last']=rel(cr['last_tx']); row[name+'_miss']=rel(cr['first_missing_tx'])
  cand=[]
  if (d/'steps.tsv').exists():
   for line in (d/'steps.tsv').read_text().splitlines():
    vals=list(map(int,line.split()));assert len(vals)==len(fields)
    item=dict(zip(fields,vals))
    if time<item['trigger']<time+800000000:cand.append(item)
  cand.sort(key=lambda e:e['trigger'])
  row['events']=len(cand)
  r=cand[0] if cand else {}
  for field in fields:
   val=r.get(field)
   if field in fields[7:-1]:
    val=(delta(val) if field=='requested' else rel(val)) if val!=None else None
   row['step_'+field]=val
  row['decision_to_send']=delta(r['send0']-r['trigger']) if r.get('send0') else None
  row['send_elapsed']=delta(r['send1']-r['send0']) if r.get('send1') else None
  row['poll_extra']=delta(r['poll1']-r['poll0']-r['requested']) if r.get('poll0') else None
  yield row
cases=[]
for cf in sorted(P('vm/runs').glob('*/case.json')):
 info=load(cf)
 if info['result']=='in-progress':continue
 fw=info['fw'];path=cf.parent/fw
 meta=info[fw];command=meta['command']
 assert command[command.index('-nic')+1]=='none' and 'addr.type=unix' in command[command.index('-netdev')+1] and '-nodefaults'in command
 assert meta['exit']==0 and meta['boot'] and meta['base_chain']
 assert info['ipk']==stock and mod in (path/'proxy_guard_observe.so.txt').read_text()
 if 'test_variant' in info:
  assert info['test_module_sha256'] in (path/'profile.txt').read_text()
 if info['result']=='executed': assert info['verified']
 cases.append(dict(vm=group(cf),script=info['script'],fw=fw,version=info['variant'],ipk=info['ipk'],module=info.get('test_module_sha256',mod),result=info['result'],boot=meta['boot'],rc=meta['exit'],unix_only=True,record_hash=sha(cf)))
table('guests.tsv',cases)
data=list(summarize_raw(P('vm/runs').glob('*/*/evidence/*-measure.json')))
table('retest.tsv',data)
def pct(v,p):return sorted(v)[math.ceil(len(v)*p)-1]
def stats(k,group):
 v=[r['cutoff']for r in group]; gaps=[r['gap']for r in group];d=[r['decision_to_send'] for r in group if r['decision_to_send'] is not None]
 return dict(tag=k,n=len(group),p50=round(statistics.median(v),6),p95=pct(v,0.95),maximum=max(v),within=sum(r['result']=='within' for r in group),
             over=sum(r['result']=='over' for r in group),unclear=sum(r['result']=='unknown' for r in group),max_gap=max(gaps),median_gap=round(statistics.median(gaps),6),
             over_after_pidfd=sum(r['last_pass']-r['pidfd']>40 for r in group),early=sum(r['cutoff']<r['last_pidfd_unready']for r in group),urgent=sum(r['step_urgent']==1 for r in group),
             triggered=len(d),max_prep=max(d,default=None))
def key(r):return r['code']+'-'+r['probe']+'-'+r['case']
results=[]
for k in sorted(set(map(key,data))):
 results.append(stats(k,[r for r in data if key(r)==k]))
for k in sorted(set(r['code']+'-'+r['probe'] for r in data)):
 results.append(stats(k,[r for r in data if r['code']+'-'+r['probe']==k]))
table('stats.tsv',results)
print('cases',collections.Counter(c['result'] for c in cases),'events',len(data))
for r in results:print(r['tag'],r['n'],'median/p95/max',*['%.3f'%r[x] for x in ['p50','p95','maximum']],r['over'],r['unclear'],'gap %.3f'%r['max_gap'],'urgent',r['urgent'],'trig',r['triggered'])
for r in data:
 if r['result']!='within':print(r['vm'],r['trial'],r['code'],*(r[k]for k in ['pending','exit_flag','runnable_wait','pidfd','step_trigger','step_send0','step_ack','last_pass','cutoff','result']))

