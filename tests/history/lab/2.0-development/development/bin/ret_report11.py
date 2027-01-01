if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import statistics as st
s=[]
for d in sorted(o.glob('retention/*')):
 m=read(d/'manifest.json')
 if not m.get('stopped'):continue
 assert m['ok'] and m['server']=='sing-box' and m['kvm']['enabled'] and m['powered_off'] and not m['status'] and not any(m.get(k)for k in ['capture_error','export_error','error'])
 assert m['tester_sha256']==sha(w/'opt/proto/retention1.py')
 a=d/'evidence/steady'
 c=read(a/'complete.json')
 assert c['ok'] and m['duration_seconds']==c['duration_seconds']==1800
 points=read(a/'samples.json');gap=m['period']
 assert gap in (3,15) and len(points)==1800//gap
 assert all(all(x['wire'].values()) and len(x['wire'])==4 for x in points)
 assert all(x['status']['enforcement']=='allowing' or x['status']['enforcement']=='unverified' and x['live_checks'][-1]['enforcement']=='allowing' for x in points)
 for role in ('daemon','fast_watch','heartbeat_watch','supervisor'):
  all_rows=[[r for r in entry['mem'].values() if r['role']==role and r['depth']==0]for entry in points]
  assert all(len(rows)==1 for rows in all_rows)
  series=[j[0]for j in all_rows]
  assert len({q['pid']for q in series})==1
  start_mid=120//gap
  base=dict(firmware=m['fw'],interval_s=gap,role=role,samples=len(points),wire_probes_per_sample=4,fd_min=min(r['fd_count']for r in series),fd_max=max(r['fd_count']for r in series))
  for metric in ('VmRSS','RssAnon','RssFile','VmData'):
   samples=[q[metric]for q in series]
   first=st.median(samples[:start_mid]);end=st.median(samples[-start_mid:])
   base[metric+'_start_kib']=first;base[metric+'_end_kib']=end;base[metric+'_change_kib']=end-first
  s.append(dict(**base,run=d.name,raw_sha256=sha(a/'samples.json'),tester=m['tester_sha256']))
  print(role,gap,base['VmRSS_change_kib'],base['RssAnon_change_kib'],base['VmData_change_kib'])
assert len(s)==8
table('process-retention',s)
