if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,os,json,sys,math,collections,csv,statistics
root=P.cwd()
output=root/'report'
output.mkdir(exist_ok=True)
def rows(f):return [json.loads(l) for l in f.read_text().splitlines()]if f.is_file()else []
def dump(name,data):
 if not data:return
 with (output/name).open('w') as f:
  writer=csv.DictWriter(f,fieldnames=data[0].keys(),delimiter='\t',lineterminator='\n')
  writer.writeheader();writer.writerows(data)
def ms(n):return round(n/1e6,6)
groups=['client','renew','series','traced','blocktime','load','synced','contention']
data=[];ids=collections.Counter()
for g in groups:
 for f in sorted(P('fwproof' if g=='contention' else g,'runs').glob('*/case.json')):
  c=json.loads(f.read_text())
  if c['result']!='executed':continue
  d=f.parent/c['fw']/'evidence'; label=f.parent.name
  previous=c['scenario'].endswith('prev')
  ids[g]+=1
  assert c['verified'] and c['ipk']==(P('vm/prev' if previous else 'candidate')/'SHA256SUMS').read_text().split()[0]
  for p in sorted(d.glob('*-measure.json')):
   t=p.name[:-len('-measure.json')]
   m=json.loads(p.read_text())
   assert set(m['paths'])=={'tcp4','udp4','tcp6','udp6'}
   shutdown=m['exit_ns']
   threads=(None,None)
   event=p.with_name(t+'-timeline.tsv')
   if event.exists():
    lines=event.read_text().splitlines()
    hdr=lines[0].split();assert int(hdr[4])==m['pid'] and int(hdr[6])>0
    shutdown=min(shutdown,int(hdr[6]))
    if g=='synced':
     renewal=m['renew_ns']
     workers=[line.split() for line in lines[2:] if line.split()[2]!=hdr[2]]
     pre=[w for w in workers if int(w[1])<renewal]
     post=[w for w in workers if int(w[0])>=renewal]
     threads=(pre[-1][2] if pre else None,post[0][2] if post else None)
   a=list(m['paths'].values())
   assert all(x['sent']-x['last']>12 and x['end_tx']>m['flush_ns']+130000000 for x in a),p
   stop=max(x['first_missing_tx']for x in a)
   last=max(x['last_tx']for x in a)
   data.append(dict(version=c['variant'],group=g,fw=c['fw'],client=c['client'],scenario=c['scenario'],id=label[-8:],target=t.split('-')[-1],trial=t,stop_ms=ms(stop-shutdown),bench_ms=ms(stop-m['exit_ns']),signal_ms=ms(stop-m['kill_ns']),last_tx_ms=ms(last-shutdown),upper_ms=ms(stop-m['last_live_ns']),holes=sum(v['holes']for v in a),thread_before=threads[0],thread_after=threads[1],file=str(p)))
dump('exit-timings.tsv',data)
print('completed cases',dict(ids))
allnew=[x for x in data if x['version']=='2.1.0-r6']
totals=[]
for key,mask in [('all',allnew),('original',[x for x in allnew if x['group'] not in ('traced','blocktime')])]+[(k,[x for x in allnew if x['group']==k])for k in groups]+[('r1-synced',[x for x in data if x['version']=='2.1.0-r1' and x['group']=='synced']),('r1-contention',[x for x in data if x['version']=='2.1.0-r1' and x['group']=='contention'])]:
 if not mask:continue
 v=sorted(x['stop_ms']for x in mask);p95=v[math.ceil(len(v)*.95)-1]
 match=sum(x['thread_before']!=None and x['thread_before']==x['thread_after'] for x in mask)
 row=dict(group=key,n=len(v),median=round(statistics.median(v),3),p95=round(p95,3),maximum=round(v[-1],3),ge40=sum(x>=40 for x in v),gt40=sum(x>40 for x in v),same_thread_at_renewal=match if key in ("synced","r1-synced") else None,holes=sum(x['holes'] for x in mask))
 totals.append(row)
 print(*row.values())
dump('exit-stats.tsv',totals)
assert len({(k['id'],k['trial'])for k in data})==len(data)
if '--final' in sys.argv:
 assert len(allnew)==286 and len(data)==350 and sum(v['group'] not in ('traced','blocktime') for v in allnew)==190
 assert len({hashlib.sha256(P(q['file']).read_bytes()).hexdigest() for q in data})==len(data)
 print('unique measurements',len(data),'of which',len(allnew),'candidate',collections.Counter(q['target']for q in allnew))

