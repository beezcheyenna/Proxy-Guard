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


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

times=[];issues=[];complete={};outcomes=[]
for m in sorted((o/'campaigns').glob('*/progress.json')):
 for a in read(m):
  if a['args'][1]!='protocol_matrix':continue
  if a['state'] in ('running','queued'):
   assert os.getenv('INTERIM')
   continue
  fw,_,client,mode=a['args']
  assert fw=='ow24'and client=='pwx'and mode in ('public','web')and a['env']=={'PG_SUPP':'late10p'}
  assert a['driver']=='extra'
  name=m.parent.name+'/%03d'%a['index']
  d=o/'runs'/a['ref'];md=read(d/'manifest.json')
  assert md['kvm']['enabled'] and md['stopped'] and md['status']==0 and md['integrity_rc']==0
  assert md['id']==d.name and md['fw']==fw and md['extra_sha']==sha(w/'opt/proto/extra-late10p.raw')
  b=d/'evidence/pg-acceptance/candidate8-protocol';doc=read(b/'complete.json')
  assert set(doc['cases'])=={'naive','naive-quic','ss','hy'}and doc['ok']==md['ok']
  passed=a['state']=='passed'
  assert passed==bool(md['ok']and md.get('powered_off')and not a['rc'])
  if passed:
   assert mode not in complete
   complete[mode]=(a['start'],name)
  for key,z in doc['cases'].items():
   r=b/key;path=r/'pg-integration-result.json';result=read(path)
   assert result['case']==key and result['ok']==z['ok'] and len(result['checks'])==z['checks']
   if result['ok']:
    assert z['checks']==33 and result['checks'][-1].startswith('native restart completes at least sixty uninterrupted seconds')
    assert not z['error']
   x=dict(job=name,mode=mode,firmware=fw,profile=key,assertions=z['checks'],guest_case_pass=z['ok'],suite_verified=passed,run=d.name,manifest_sha256=sha(d/'manifest.json'),result_sha256=sha(path),subsequent_suite='',heartbeat_rc='',heartbeat_ms='',last_probe='',last_phase='',recent_revocation=False)
   outcomes.append(x)
   if not z['ok']:
    assert not passed and z['error']
    info=r/'pg-runtime71.json'
    if info.exists():
     state=read(info)
     probe=json.loads(state.get('heartbeat.json')or'{}')
     events=[json.loads(l)for l in (state.get('events.jsonl')or'').splitlines()if l.strip()]
     main=json.loads(state.get('status.json')or'{}')
     x.update(heartbeat_rc=probe.get('curl_code'),heartbeat_ms=probe.get('milliseconds'),last_probe=probe.get('checked_at'),last_phase=main.get('phase'),recent_revocation=any(v.get('event')=='lease_revoked'and abs((v.get('time')or 0)-(probe.get('checked_at')or 0))<=5 for v in events))
   if not passed:issues.append((x,a['end']))
for item,t in issues:
 if item['mode']in complete:
  tx,n=complete[item['mode']];assert tx>t
  item.update(subsequent_suite=n)
print('protocol matrix',sorted(complete),len(outcomes),'records, failed profiles',[(t['job'],t['profile'],t['heartbeat_rc'])for t,_ in issues if not t['guest_case_pass']])
if os.getenv('INTERIM'):sys.exit()
assert len(complete)==2 and all(x['subsequent_suite']for x,_ in issues)
assert sum(x['suite_verified'] for x in outcomes)==8
table('protocol-matrix',outcomes)
save('protocol-matrix-summary',dict(verified_profiles=8,firmware='ow24',modes=sorted(complete),failed_profiles=sum(not x['guest_case_pass']for x in outcomes),profiles=['hy','ss','naive','naive-quic'],scope='Supplemental matrix with the offline IPK client set on OpenWrt 24 only. A successful suite includes a restart and a full sensitive observation period. Failed suite diagnostics come from the last guest runtime snapshot. A heartbeat error near a revocation does not identify the underlying transport fault.'))
