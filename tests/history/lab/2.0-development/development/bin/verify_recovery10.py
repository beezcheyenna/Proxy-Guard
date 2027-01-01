if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v10'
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

from collections import Counter
rows=[]
for series in ('optEdges','recoverGate','gateProof','guardProof'):
 for row,d,m in campaign(series,series!='optEdges'):
  if series=='optEdges' and row['test']!='official_recover':continue
  f=d/'fault'
  passed=row['passed']=='True'
  latest=series!='optEdges'
  assert passed==latest
  if latest:
   assert m['tester_sha256']==sha(w/'opt/proto/resumetest1.py')
   assert os.getenv('INTERIM') or sha(w/'src/tests/native_fast_watch_fault.py')==m['tester_sha256']
  c=read(f/'complete.json')
  assert c['ok']==passed and c['original_configuration_restored']
  fields=dict(job=row['job'],firmware=row['firmware'],test=row['test'],passed=passed,executed_latest=latest,checks=len(c['checks']),sha256=sha(f/'complete.json'))
  rows.append(fields)
  if row['test']!='official_recover':continue
  frozen=read(f/'frozen-probes.json')
  assert frozen['before']==frozen['after']>0 and len(frozen['observations'])==13
  assert all(o['blocked'] and not o['probe_running'] and o['probe_started']==o['native_session']==o['evidence']==None and o['last_probe']==0 for o in frozen['observations'])
  p=f/'requalification-timeout.json'
  log=read(p)
  first=next(z['fast']for z in log if z['fast']['phase']=='delay')
  assert first['cause'] in ('watchdog','interruption') and first['delay_until']==first['episode']['started_uptime']+15
  assert first['all_up'] and first['holding'] and not first['stale']
  if not latest:
   assert first['cause']=='interruption' and 'no fast watcher observation' in c['error']
  failed=[k for k in log if k['heartbeat'].get('curl_code')==28 and k['heartbeat']['fast_trip']==first['trip'] and k['heartbeat']['started_uptime']>=first['delay_until']]
  assert failed and all(a['fast']['holding']and not a['heartbeat']['allowed'] and a['fast']['trip']==first['trip']and a['fast']['phase']=='sensitive'for a in failed)
  t=failed[0]['heartbeat']['checked_uptime']
  assert any(a['fast'].get('heartbeat_seen',0)>=t and a['main']['last_probe_ok'] is False and a['main'].get('last_probe_inconclusive') is True and (a['main']['last_https_uptime']or 0)>=t for a in failed)
  stat=dict(watch_cause=first['cause'],delay=15,first_timeout=t,inconclusive=True,no_new_connections_while_frozen=True,timeout_gate_closed=True,timeline_sha256=sha(p))
  if passed:
   rules=read(f/'requalification-upstream-rules.json')
   dropped=sum(e['counter']['packets'] for z in rules['nftables'] for e in z.get('rule',{}).get('expr',[]) if 'counter'in e)
   assert dropped>0
   transcript=(d/'test.log').read_text()
   assert 'unanswered official HTTPS does not release any dual-stack transport' in transcript and 'all four paths recover after watcher replacement' in transcript
   stat.update(upstream_packets_dropped=dropped,recovered=True)
  fields.update(stat)
if not os.getenv('INTERIM'):
 assert Counter(x['job'].split('/')[0]for x in rows)=={'optEdges':2,'gateProof':4,'guardProof':2,'recoverGate':2}
save('watcher-recovery',rows)
print(len(rows),sum(a['checks'] for a in rows),[(a['job'],a['watch_cause'])for a in rows if 'watch_cause'in a])
