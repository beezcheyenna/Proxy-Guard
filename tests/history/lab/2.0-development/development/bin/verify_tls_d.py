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

rows=[];errors=[]
for group in ('tlsLimits','tlsRepeat'):
 for r,d,m in campaign(group):
  assert m['tester_sha256']==sha(w/'src/tests/native_tls_policy.py')
  typ=r['test'];answer=d/'tls-results.jsonl'
  t=[json.loads(l)for l in answer.read_text().splitlines()]
  limit={'tls_trace':4,'tls_max':15,'tls_min':1}.get(typ,2)
  if group=='tlsLimits':
   g=read(d/'tls-guest-context.json')
   assert int(g['timeout_seconds'])==limit and g['finished_uptime']>g['started_uptime'] and g['stable_loopback_seconds']>=20
  cases={e['case']:e for e in t}
  assert len(cases)==len(t) and len(t)=={'tls_pair':2,'tls_timing':2,'tls_header':1}.get(typ,19)
  for key,e in cases.items():
   v=e['result'];rc=v['rc'];ok=v.get('ok')
   assert int(e['deadline_seconds'])==limit
   if key in ('timeout','tls12_timeout','response_started'):
    assert rc==28 and ok is False and e['wall_ms']>=limit*1000-100
    if key=='response_started':assert v.get('received_http_status')==200
   elif key in ('late_normal','late_recheck'):
    assert v['received_http_status']==200 and v['milliseconds']>=limit*1000 and 0<v['request_ms']<limit*1000
    assert ok is (key=='late_normal') and rc==(0 if ok else 28)
   elif key=='expired_recheck':
    assert rc==28 and ok is False and not e['server_attempts'] and not e['requests'] and not v['request_ms']
   elif key in ('official11','ordinary11','untrusted','wrong_hostname'):
    assert rc==(35 if key.endswith('11')else 60) and not ok
   elif key in ('forbidden','wrong_body'):
    assert ok is False and v['received_http_status']==(403 if key=='forbidden'else 200)
   elif key in ('ordinary12','ordinary13'):assert rc==0 and e['requests'][0][0]=='TLSv1.'+key[-1]
   else:assert rc==0 and ok is True
   rows.append(dict(job=r['job'],firmware=r['firmware'],case=key,limit_s=limit,wall_ms=round(e['wall_ms']),request_ms=v.get('request_ms'),curl=rc,received_status=v.get('received_http_status'),passed=True,results_sha256=sha(answer)))
assert len(rows)==162
for k in ['optEdges','tlsBounds']:
 for r,d,m in campaign(k,False):
  if r['passed']=='True' or r['test']not in ['tls_trace','tls_max']:continue
  t=[json.loads(l)for l in open(d/'tls-results.jsonl')][-1]
  rc=t['result']['rc'];wall=t['wall_ms'];bound=int(t['deadline_seconds'])
  if bound==4:assert t['case']=='late_normal' and rc==0 and wall<4000
  else:assert bound==15 and t['case']=='timeout' and rc==56 and 5000<wall<7000
  errors.append(dict(job=r['job'],case=t['case'],limit_s=bound,elapsed_ms=wall,curl=rc,request_ms=t['result']['request_ms']))
assert len(errors)==4
table('tls-timeouts',rows);save('tls-first-observations',errors)
version=sha(w/'src/tests/vm_boot_guard.py')
history=[]
for r,d,m in campaign('bootFinal'):
 trial=read(d/'legacy-fault.json');timeline=trial['timeline'];client=read(d/'pg-integration-result.json')
 assert version==trial['source_sha256'] and client['ok'] and len(client['checks'])>=23
 assert 'boot_wait' in trial['phases'] and trial['phases'][-1]=='delay' and trial['recovered']>=1
 assert timeline['begin']<=timeline['ready'] and timeline['ready']+15==timeline['deadline'] and abs(timeline['logged']-timeline['ready'])<=2
 assert trial['legacy']['successes']==0 and trial['legacy']['traffic']==[dict(tcp4=False,tcp6=False,udp4=False,udp6=False)]
 assert json.loads(client['checks'][-1].split('paths ')[-1])==dict(tcp4=True,tcp6=True,udp4=True,udp6=True)
 history.append(dict(job=r['job'],timing=timeline,checks=len(client['checks']),verified=True,source_sha256=version,sha256=sha(d/'legacy-fault.json')))
for r,d,m in campaign('legacyClient'):
 v=read(d/'legacy-reinstall.json')
 apk=r['firmware']=='ow25'
 p,=[i for i in csvs('builds')if i['architecture']=='x86_64'and i['format']==('APK'if apk else'IPK')]
 assert v['archive_sha256']==p['sha256'] and v['signed_apk']==apk and v['sha256_verified'] and v['source_sha256']==version
 assert v['files']==102 and len(v['checks'])==2 and v['initial_config_checks']==12+int(apk)
 history.append(dict(job=r['job'],verified=True,sha256=sha(d/'legacy-reinstall.json'),**v))
assert len(history)==4
save('legacy-compatibility',history)
print('TLS',len(rows),'legacy',len(history))
