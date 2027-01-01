if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os,hashlib,csv,collections
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd()and w in o.parents
def read(p):return json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def summarize(raw):
 assert len(raw)==8
 assert all(r['observed_source']==r['expected_source']and r['samples']>60 and r['period']==(.06 if r['type']=='new'else .012)for r in raw)
 udp=[r for r in raw if r['label'].endswith('udp')and r['type']=='new']
 assert len(udp)==2
 assert sum(r['failures']for r in raw if r not in udp)==0
 total=sum(r['samples']for r in raw)
 new=sum(r['samples']for r in udp)
 lost=sum(r['failures']for r in udp)
 return dict(total=total,new_UDP=new,new_UDP_timeout=lost,new_UDP_timeout_pct=round(100*lost/new,3),other_timeouts=0)
rows=[];proof=[]
trace={r['job']:r for r in read(dest/'packet-traces.json') if r.get('job')}
for r in csv.DictReader((dest/'traffic.csv').open(encoding='utf-8-sig')):
 if r['job']not in ['wireOn/000','wireOff/000']:continue
 k=r['job']
 e=o/'runs'/r['run']/'evidence'
 stat=summarize(read(e/'traffic-comparison.json')['streams'])
 assert stat['total']==int(r['total']) and stat['new_UDP_timeout']==int(r['udp_failed'])==trace[k]['summary']['fail 1 LAN 1 SOCKS 0 PEER']
 rows.append(dict(state='enabled'if r['enabled']=='True'else'disabled',run=r['run'],**stat,arrived_at_SOCKS_no_echo=stat['new_UDP_timeout'],data_sha256=sha(e/'traffic-comparison.json')))
for f in sorted((o/'controls').glob('ow24-absent-*/verified.json')):
 v=read(f);d=f.parent;e=d/'evidence';m=read(d/'manifest.json');assert m['ok']and m['powered_off'] and m['stopped'] and m['kvm']['enabled'] and m['status']==0 and m['test']=='absent'
 assert all(sha(e/k)==s for k,s in v['checksums'].items())
 assert 'PASS-ABSENT'in (e/'before.log').read_text() and 'PASS-ABSENT'in (e/'after.log').read_text()
 assert v['workload_sha256']==sha(w/'src/tests/native_schedule_traffic.py')
 stat=summarize(v['streams'])
 assert v['trace']['summary'].get('fail 1 LAN 1 SOCKS 0 PEER',0)==stat['new_UDP_timeout']
 assert sum(v['trace']['summary'].values())==stat['new_UDP']
 rows.append(dict(state='never_installed',run=d.name,**stat,arrived_at_SOCKS_no_echo=stat['new_UDP_timeout'],data_sha256=sha(e/'raw.json')))
 proof.append({k:v[k]for k in v if k!='streams'})
assert len(rows)>=3 and proof
with (dest/'xray-controls.csv').open('w',encoding='utf-8-sig',newline='')as f:
 csvout=csv.DictWriter(f,list(rows[0]));csvout.writeheader();csvout.writerows(rows)
(dest/'xray-absence.json').write_text(json.dumps(proof,indent=1)+'\n')
for r in rows:print(r['state'],r['total'],r['new_UDP'],r['new_UDP_timeout'],r['arrived_at_SOCKS_no_echo'])
