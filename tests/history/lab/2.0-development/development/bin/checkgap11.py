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
def records(p):return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
def events(e):return [(item['event'],item['recorded_uptime']) for item in records(e/'runtime/fast-events.jsonl')]
def stamp(d):return {p.name:sha(p)for p in [d/'runtime/fast-events.jsonl',d/'pg-native-status-history.jsonl',d/'system.log',d/'pg-integration-result.json']}
def hist(e):return [(v['observed_monotonic'],v['status'])for v in records(e/'pg-native-status-history.jsonl')]
proof=[]
for kind in ['scheduler','watcher']:
 r,e,m=next(campaign('gap'+kind))
 assert m['gap_kind']==kind and m['gap_sha']==sha(w/'opt/proto/client-gap')
 data=read(e/'extra-pause.json')
 pre,post,fresh=[data[k]for k in ('initial','after','restored')]
 assert pre['sets']['service_ifaces'] and pre['enforcement']=='allowing'
 assert not post['sets']['service_ifaces'] and post['enforcement']=='blocked'
 assert fresh['sets']['service_ifaces'] and fresh['enforcement']=='allowing' and fresh['checked']>pre['t']+5 and fresh['stable']<7
 if kind=='scheduler':assert m['paused_process_s']>=6.2
 else:
  assert not data['frozen']['sets']['service_ifaces']
  assert data['frozen']['enforcement']=='blocked' and 'expired service permission blocks IPv4 and IPv6 TCP and UDP even while paused' in (e/'test.log').read_text()
 end=events(e)[-3:]
 assert [ev for ev,_ in end]==['fast_permit_expired','fast_restored','fast_normal']
 assert end[2][1]-end[1][1]>=59 and any(v['fast_watch']['stable_elapsed']>=60 and v['fast_watch']['phase']=='normal' for t,v in hist(e) if t>=end[2][1]-.5)
 assert 'the four routes work after a fresh heartbeat' in (e/'test.log').read_text()
 proof.append(dict(job=r['job'],run=r['run'],condition=kind,guest_pause_s=m.get('paused_process_s'),evidence=data,stable_qualification=end,hashes=stamp(e),timing_sha256=sha(e/'extra-pause.json'),verified=True))
clean=[]
baselines=[(r,e,m)for r,e,m in campaign('compat',False) if (m['fw'],m['combo'],m['mode'],r['test'])==('im25','oct','public','client_guard')]
assert len(baselines)==1
for r,e,m in baselines+list(campaign('clientRetryOct')):
 assert r['passed']=='True'
 result=read(e/'pg-integration-result.json')
 assert result['ok'] and any('native client restart completes stable observation' in v for v in result['checks'])
 assert events(e)[-1][0]=='fast_normal'
 clean.append(dict(job=r['job'],run=r['run'],checks=len(result['checks']),seconds=result['seconds'],sha256=stamp(e)))
assert len(clean)==3
save('service-lease-review',dict(repeated=clean,positive_controls=proof))
print('service permission',len(clean),'controls',len(proof))
