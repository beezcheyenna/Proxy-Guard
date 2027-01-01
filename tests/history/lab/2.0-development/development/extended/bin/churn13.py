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

data=[]
for r,d,m in campaign('pwxPressure'):
 f=d/'listener-stress.json';v=read(f)
 assert m['server']=='sing-box' and m['combo']=='pwx' and m['transport']=='socks'
 assert m['tester_sha256']==sha(w/'opt/proto/listen_pwx11.py')
 assert v['count']==27000 and v['failures']==v['third']==v['errors']==0
 assert v['batches']>100 and v['replies']>=10 and not v['details']
 base=v['base']
 assert base['client']=='passwall' and base['all_up']and base['available']and all(base[k]and base['identities'][k]for k in ('tcp','udp','dns'))
 data.append(dict(job=r['job'],run=r['run'],fw=m['fw'],client=m['combo'],observations=v['count'],dns_replies=v['replies'],immediate_checks=v['rescans'],failed_classifications=v['failures'],dns_errors=v['errors'],udp_bind_batches=v['batches'],udp_binds=v['batches']*105,identity_observation='process' if all('/cmdline:'in item for item in base['identities'].values())else'process and socket',result_sha256=sha(f),test_sha256=m['tester_sha256']))
assert len(data)==3 and {r['fw']for r in data}=={'ow24','is24','is25'}
table('process-churn',data)
print(sum(r['observations'] for r in data),sum(r['udp_binds'] for r in data),sum(r['dns_replies'] for r in data))
