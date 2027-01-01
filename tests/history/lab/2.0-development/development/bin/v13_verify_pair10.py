if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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

out=[]
for r,d,m in campaign('pairComplete'):
 assert m['test']=='ambiguous' and m['second-deps_rc']==0
 t=(d/'second-deps.log').read_text()
 files={f:h for h,f in re.findall('^([a-f0-9]{64})  ((?:geoview|v2ray-geoip|v2ray-geosite)[-_].+[.](?:ipk|apk))$',t,re.M)}
 assert len(files)==3
 raw=read(d/'ambiguous-client-profile.json')
 assert set(raw['installed'])=={'passwall','passwall2'}
 val=read(d/'ambiguous-proxy-discovery.json')
 assert val['error']==raw['error']=='multiple_clients_select_one'
 assert val['available'] is False and raw['available'] is False
 assert not any(val.get(k) for k in ['socks_port','proxy_ports','dns_ports'])
 preflight=read(d/'ambiguous-proxy-preflight.json')
 assert preflight['ok'] and preflight['read_only']
 log=(d/'test.log').read_text()
 assert all(s in log for s in ['manual selection resolves the running PassWall','a different manual port carries no inferred identity','neither manual diagnostic changes firewall enforcement'])
 out.append(dict(job=r['job'],firmware=r['firmware'],dependencies=files,automatic=val['error'],manual=True,read_only=True,checks=sum(l.startswith('PASS') for l in log.splitlines()),log_sha256=sha(d/'test.log')))
assert len(out)==2 and {r['firmware']for r in out}=={'ow24','ow25'}
save('ambiguous-discovery',out)
print(len(out),sum(a['checks'] for a in out))
