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



import shutil,subprocess as sp,tempfile,math
def remaining(r):
 return [(((v['nftables'][-1]['set'].get('elem')or[{}])[0].get('elem')or{}).get('expires'))for v in r['rules']]
def pick(rows,name):
 r,=[s for s in rows if s['label']==name]
 return r
src=w/'src/package/root/usr/lib/proxy-guard/fast-state.uc'
code="""import { heartbeat_gap_until } from './fast-state.uc';
import { readfile } from 'fs';
let rows=json(readfile('./records.json'));
for (let r in rows) {
 let hb=r.hb, e=r.expected, t=r.at, end=r.kernel;
 let normal=heartbeat_gap_until(hb,e,t,end);
 let results=[];
 for (let change in [{pending:'grant'},{pending:'revoke'},{reset_health:true},{failures:1},{last_ok:false},{allowed:false},
   {native_session:'other'},{fast_trip:hb.fast_trip+1},{committed_lease:null},{gate_expires_uptime:null},
   {lease_write:{...hb.lease_write,result:'cancelled'}},{lease_write:{...hb.lease_write,result:'busy'}},
   {lease_write:{...hb.lease_write,result:'failed'}},{lease_write:{...hb.lease_write,revocation:true}},
   {committed_lease:{...hb.committed_lease,checked_uptime:hb.checked_uptime-1}},
   {lease_write:{...hb.lease_write,gate_expires_uptime:hb.gate_expires_uptime+1}},
   {committed_lease:{...hb.committed_lease,gate_expires_uptime:hb.checked_uptime-1}},
   {policy_instance:hb.policy_instance+1},{revoked_at:hb.checked_uptime},{raw_stamp:'other'}])
  push(results,heartbeat_gap_until({...hb,...change},e,t,end));
 push(results, heartbeat_gap_until(hb,e,t,t));
 push(results, heartbeat_gap_until(hb,e,t,null));
 print(sprintf('%J\\n',[normal,results]));
}
"""
data=[];rows=[]
for f in sorted(o.glob('runs/*-race-*/manifest.json')):
 m=read(f)
 if not m.get('stopped')and os.getenv('INTERIM'):continue
 d=f.parent;fw=m['fw'];variant=m['variant'];folder=d/'evidence/steady'
 a=read(folder/'complete.json')
 if 'diagnosis' not in a:continue
 q=read(folder/'samples.json')
 before=pick(q,'before');x=pick(q,'release');hb=x['heartbeat'];r=remaining(x)
 gate=min(v for v in r[:2]if v is not None) if all(type(v)in(int,float) and v>0 for v in r[:2])else 0
 c=before['heartbeat'];s=before['fast']
 expected=dict(stamp=c['stamp'],raw_stamp=c['raw_stamp'],boot=c['boot'],control=c['generation'],epoch=c['policy_epoch'],instance=c['policy_instance'],trip=s['trip'],generation=s['generation'],session=c['native_session'])
 data.append(dict(hb=hb,expected=expected,at=x['up'],kernel=x['up']+gate))
 rows.append(dict(firmware=fw,variant=variant,run=m['id'],guest_pass=m['ok'],heartbeat_update=hb.get('lease_write',{}).get('result'),sample_time=hb['checked_uptime'],receipt_time=(hb.get('committed_lease')or{}).get('checked_uptime'),health_remaining=r[0],heartbeat_remaining=r[1],service_remaining=r[2],sample_sha256=sha(folder/'samples.json')))
assert data
with tempfile.TemporaryDirectory(dir=w/'tmp') as tmp:
 root=P(tmp);shutil.copyfile(src,root/'fast-state.uc')
 (root/'records.json').write_text(json.dumps(data))
 (root/'proof.uc').write_text(code)
 out=sp.run(['ucode','proof.uc'],cwd=root,stdout=sp.PIPE,stderr=sp.PIPE)
 if out.returncode:print(out.stderr[:420]);raise RuntimeError('UCODE')
 parsed=[json.loads(l)for l in out.stdout.splitlines()]
assert len(parsed)==len(data)
for r,v,(deadline,rejected)in zip(rows,data,parsed,strict=True):
 hb=v['hb'];r['verified_deadline']=deadline;r['negative_cases']=len(rejected)
 assert len(rejected)==22 and all(k is None for k in rejected)
 if not r['guest_pass']and r['heartbeat_update']=='cancelled':
  assert deadline==None and r['receipt_time']<r['sample_time']
 if r['guest_pass']and r['variant']in ('live','five'):
  assert deadline is not None and v['at']<deadline and math.isclose(deadline,min(v['kernel'],hb['gate_expires_uptime'],hb['success_deadline']),abs_tol=1e-5),(r['run'],deadline)
 if r['variant']in ('healthy','heartbeat')and r['guest_pass']:assert deadline is None
table('service-gap-replay',rows)
totals=dict(runtime_module_sha256=sha(src),test_code_sha256=hashlib.sha256(code.encode()).hexdigest(),captured=len(rows),honored=sum(r['verified_deadline']!=None for r in rows),cancelled=sum(r['heartbeat_update']=='cancelled' for r in rows),negative_checks=sum(r['negative_cases']for r in rows),incompatible_accepted=0,scope='The installed state machine is evaluated offline against the heartbeat and kernel deadlines in each recorded release. The service lease is checked separately in the original guest trials.')
print('proof replay',len(rows),'cancelled',totals['cancelled'],'negative',totals['negative_checks'])
if not os.getenv('INTERIM'):
 assert totals['cancelled']>=1 and sum(r['guest_pass']for r in rows)==30
 save('service-gap-replay-summary',totals)
