if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv, json, statistics as st, math,sys
from collections import Counter
R=P.cwd()
def doc(p):return json.loads(p.read_text())
def tab(p):return list(csv.DictReader(p.open(),delimiter='\t'))
def save(p,items):
 with p.open('w')as f:
  w=csv.DictWriter(f,fieldnames=items[0].keys(),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(items)
def stat(data):
 return min(data),st.median(data),sorted(data)[math.ceil(len(data)*.95)-1],max(data)
def detail(rows):
 a=lambda k:[float(x[k])for x in rows]
 ms=a('stop_ms')
 return dict(n=len(rows),min=round(min(ms),4),median=round(st.median(ms),4),p95=round(stat(ms)[2],4),max=round(max(ms),4),over10=sum(x>=10 for x in ms),over40=sum(x>=40 for x in ms),max_window=round(max(a('upper_ms')),4),max_gap=round(max(a('gap_ms')),4),max_kill=round(max(a('kill_to_stop')),4),max_pass=round(max(a('last_sent_pass_ms')),4),max_notice=round(max(a('revoke_seen')),4))
raw=tab(R/'windows.tsv')
sel=[q for q in raw if q['group'] in ('synced','prior-synced')]
info=[];bindings={}
for q in sel:
 p=R.parent/q['file'];c=doc(p.parent/'run.json');m=doc(p);role=q['role'];tr=q['trial']
 fw=c['fw']
 rev='r22' if q['group']=='prior-synced' else 'r23'
 assert tr.endswith(role) and c['scenario']==('ss' if fw=='is24' else 'tproxy')+('-prev' if rev=='r22'else'-candidate')
 if (fw,rev) in bindings:
  for field in ['base','kit','media','ipk']:assert bindings[fw,rev][field]==c[field]
 bindings[fw,rev]=c
 offs=[0,3,1,5,2,0][int(tr[:2])]
 assert m['offset_ms']==offs and m['kill_ns']-m['renew_ns']>=offs*1000000 and 0<m['replace_ns']<=m['renew_ns']
 # The independent tracer may observe both the update and withdrawal in one read.
 updates=[x.split()for x in (p.parent/(tr+'-updates.tsv')).read_text().splitlines()]
 ops=' '.join(u[1]for u in updates)
 assert 'del add del' in ops and ops.endswith('del'),(p,ops)
 timeline=(p.parent/(tr+'-timeline.tsv')).read_text().splitlines()
 h=timeline[0].split();watch=int(h[2]);ready=int(h[6]);exit_t=min(ready,m['exit_ns'])
 assert ready and int(h[4])==m['pid']
 def rel(t):return round((int(t)-exit_t)/1e6,6)
 rec=[r.split() for r in timeline[2:]]
 near=[r for r in rec if int(r[1])>=m['renew_ns']-4000000 and int(r[0])<max(m['flush_ns'],exit_t)+3000000]
 main=[r for r in near if int(r[2])==watch]
 worker=[r for r in near if int(r[2])!=watch]
 sleeps=[r for r in main if r[3]=='D' and r[8]=='3' and int(r[0])<m['flush_ns'] and int(r[1])>=m['renew_ns']]
 around=[(abs(rel(r[0])),int(r[2]),rel(r[0]))for r in worker]
 before=[r for r in worker if int(r[1])<exit_t]
 poll=[r for r in before if r[8]=='7']
 paths=m['paths'];assert all(x['holes']==0 for x in paths.values())
 before_id=int(before[-1][2]) if before else None
 earliest_after=next((r for r in worker if int(r[0])>exit_t),None)
 after_id=int(earliest_after[2]) if earliest_after else None
 info.append(dict(rev=rev,wave=1 if q["case"].startswith("batch-a-") else 2,fw=fw,role=role,trial=tr,offset=offs,renew_to_signal=round((m['kill_ns']-m['renew_ns'])/1e6,5),renew_to_exit=-rel(m['renew_ns']),close_samples=len(sleeps),close_first=rel(sleeps[0][0]) if sleeps else '',close_last=rel(sleeps[-1][1]) if sleeps else '',last_worker_ms=rel(before[-1][0]) if before else '',last_poll_ms=rel(poll[-1][0]) if poll else '',worker_pre=before_id,worker_post=after_id,closest_worker=round(min(around)[0],4) if around else '',updates=ops,**{k:q[k]for k in ('stop_ms','upper_ms','gap_ms','last_sent_pass_ms','kill_to_stop','revoke_seen','file')}))
if info:save(R/'aligned.tsv',info)
for fw in ['ow24','is24']:
 if (fw,'r22') in bindings and (fw,'r23')in bindings:
  a,b=bindings[fw,'r22'],bindings[fw,'r23']
  assert a['base']==b['base'] and a['media']==b['media']
  assert {k for k in a['kit'].keys()|b['kit'].keys() if a['kit'].get(k)!=b['kit'].get(k)}=={'version','luci-app-proxy-guard_2.0.2-22_x86_64.ipk','luci-app-proxy-guard_2.0.2-23_x86_64.ipk'}
def make(name,rows):
 if not rows:return
 allstats.append({'sample':name,**detail(rows)})
 print(name,len(rows),*(round(n,3) for n in stat([float(x['stop_ms'])for x in rows])), 'peak upper',detail(rows)['max_window'],'peak signal',detail(rows)['max_kill'])
allstats=[]
for rev in ('r22','r23'):
 rows=[q for q in info if q['rev']==rev]
 make(rev,rows)
 if rows:print('  close',sum(q['close_samples']>0 for q in rows),'same_tid',sum(bool(x['worker_pre']) and x['worker_pre']==x['worker_post']for x in rows),'worker within 3ms pre-exit',sum(q['last_worker_ms']!='' and q['last_worker_ms']>=-3 for q in rows),'renew to signal',round(max(q['renew_to_signal']for q in rows),3))
 for wave in [1,2]:
  make(rev+'-wave'+str(wave),[q for q in rows if q['wave']==wave])
 for fw in ['ow24','is24']:
  make(rev+'-'+fw,[q for q in rows if q['fw']==fw])
 for role in ['manager','core']:make(rev+'-'+role,[q for q in rows if q['role']==role])
new=[r for r in raw if r['mode']!='prior']
for tag,k in [('standard',lambda v:v['group']!='synced'),('normal',lambda v:v['mode']=='normal' and v['group']!='synced'),('load',lambda v:v['mode']=='busy'),('renew',lambda v:v['group']=='renew'),('total',lambda v:True)]:
 make(tag,[r for r in new if k(r)])
if allstats:save(R/'latency-summary.tsv',allstats)
if '--final' in sys.argv:
 assert len(info)==96 and len(new)==148
 assert Counter((q['fw'],q['rev'],q['role'],q['wave']) for q in info)==Counter({(fw,r,role,w):6 for fw in ('ow24','is24')for r in ('r22','r23')for role in ('core','manager')for w in (1,2)})
 assert len([q for q in new if q['mode']=='busy'])==16
 assert len(set(q['file'] for q in new))==148
