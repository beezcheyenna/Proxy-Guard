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

import statistics
rows=[]
for f in sorted(o.glob('sockets-settled/*/manifest.json')):
 m=read(f);fw=m['fw']
 assert m['kvm']['enabled'] and m['ok'] and m['powered_off'] and m['stopped'] and m['status']==0 and not any(m.get(k)for k in ['error','capture_error','export_error'])
 d=f.parent/'evidence'
 report=d/'port-comparison.json'
 grp=read(report)
 assert [g['stage']for g in grp]==['quiet','busy']
 assert (d/'validation.log').is_file()
 assert sha(w/'builds'/('C-'+fw[-2:]+'-x86_64')/'stripped/proxy_guard_observe.so')==sha(w/'opt/proto/ports12-b'/('C-'+fw[-2:]+'-x86_64')/'stripped/proxy_guard_observe.so')
 for g in grp:
  assert g['matched'] and g['owned']==4 and g['tcp_listeners']==2 and len(g['paired'])==6
  assert (g['active_tcp'],g['udp_ports'])==((0,2) if g['stage']=='quiet' else (1536,1024))
  row=dict(firmware=fw,stage=g['stage'],active_TCP=g['active_tcp'],UDP_ports=g['udp_ports'],owned=g['owned'],identical=True,iterations=g['iterations'],orders=len(g['paired']))
  for k,name in [('oldscan','base'),('scoped','scope'),('nextscan','release')]:
   for metric,key in [('user','user_s'),('kernel','kernel_s'),('cpu','cpu_s'),('peak','peak_KiB'),('rows','materialized')]:
    row[name+'_'+key]=round(statistics.median(r[k][metric]for r in g['paired']),5)
   assert abs(row[name+'_cpu_s']-g[k])<0.0001
  row['reduction_pct']=round(100*(1-row['release_cpu_s']/row['base_cpu_s']),2)
  assert row['release_materialized']==row['scope_materialized']<=row['base_materialized']
  row.update(run=m['id'],proof_sha256=sha(report),manifest_sha256=sha(f))
  rows.append(row)
  print(fw,g['stage'],row['base_cpu_s'],row['release_cpu_s'],row['reduction_pct'])
assert len(rows)==4 and len({(r['firmware'],r['stage'])for r in rows})==4
table('socket-comparison',rows)
