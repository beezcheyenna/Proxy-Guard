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
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import statistics
points=[];trials=[]
for path in sorted((o/'repairsub').glob('*/manifest.json')):
 m=read(path);d=path.parent/'evidence/steady'
 assert m['kvm']['enabled']and m['stopped']and m['status']==0 and m['powered_off'] and m['ok'] and not any(m.get(k) for k in ('error','capture_error','export_error','end_error'))
 c=read(d/'complete.json');samples=read(d/'samples.json')
 assert c['ok'] and c['original_configuration_restored']and c['duration_seconds']==300
 assert m['tester_sha256']==sha(w/'opt/proto/repairsub.py')
 r=read(d/'restart.json')
 assert c['subscription_recovery']==r and [v['signal'] for v in r]==[15,9,15]
 assert len(samples)==60 and all(all(q['wire'].values()) and len(q['wire'])==4 and q['supervision']['restart_count']==0 for q in samples)
 for n,j in enumerate(r,1):
  assert all(j[k] for k in ['new_pid','new_socket','marker_changed','live_restored'])and j['verified_wire']==4 and j['seconds']<45
  trials.append(dict(firmware=m['fw'],round=n,**j,run=m['id'],data_sha256=sha(d/'restart.json')))
 roots={e['role']for e in samples[0]['mem'].values() if not e['depth']}
 assert len(roots)==4
 for name in sorted(roots|{'listener'}):
  rows=[]
  for q in samples:
   hits=[v for v in q['mem'].values()if not v['depth'] and v['role']==name or name=='listener' and v['depth'] and v['role']=='supervisor' and v['Name']=='proxy-guard-cor' and q['mem'].get(str(v['PPid']),{}).get('Name')=='sh']
   if hits:rows.extend(hits)
  assert len(rows)==60 and len({p['pid']for p in rows})==1,(name,len(rows))
  points.append(dict(firmware=m['fw'],role=name,observations=len(rows),unchanged_pid=True,first_rss_kib=rows[0]['VmRSS'],final_rss_kib=rows[-1]['VmRSS'],min_anon_kib=min(z['RssAnon']for z in rows),max_anon_kib=max(z['RssAnon']for z in rows),test_duration_s=300,post_recovery_traffic=240,run=m['id'],raw_sha256=sha(d/'samples.json')))
assert len(trials)==6 and len(points)==10
table('monitor-recovery',trials);table('monitor-recovered-state',points)
print('proven recovery',len(trials),[v['seconds']for v in trials])
