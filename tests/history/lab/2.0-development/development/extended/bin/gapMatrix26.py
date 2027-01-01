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



import tempfile,subprocess as sp,shutil
package='src/package/root/usr/lib/proxy-guard'
current=w/package;prior=w.parent/'other17'/package
for name in ('fast-state.uc','fast-watch.uc'):
 assert sha(current/name)==sha(prior/name)
worker=(current/'worker.lua').read_text()
assert 'up=up or uptime()'in worker and 'up-f.updated_uptime<=4' in worker
assert "if c.passwall_watch and not fast then return wait('fast_missing') end"in worker
source=(current/'fast-watch.uc').read_text()
function=source[source.index('function verify_service_gap('):source.index('\nlet clock_path=',source.index('function verify_service_gap('))]
assert function.count('function ') == 1 and function.rstrip().endswith('};')
def remaining(r):
 return [(((v['nftables'][-1]['set'].get('elem')or[{}])[0].get('elem')or{}).get('expires'))for v in r['rules']]
def moment(samples,k):
 s,=[r for r in samples if r['label']==k];return s
inputs=[];actual=collections.defaultdict(set)
for series,root in [('previous',w.parent/'other17'),('release',w)]:
 for f in sorted(root.glob('artifacts/v14/runs/*-race-*/evidence/steady/complete.json')):
  run=read(f)
  if not run['ok']:continue
  manifest=f.parents[2]/'manifest.json';m=read(manifest)
  if series=='release'and not m.get('powered_off'):
   assert m['ok'] and run['ok'] and m['stopped'] and m['test_rc']==0 and m['status']==0
   continue
  assert m['ok']and m['test_rc']==0 and m['powered_off']and m['status']==0 and run['original_configuration_restored']
  assert m['tester_sha256']==sha(root/'opt/proto/gapRace18.py')
  q=read(f.parent/'samples.json');before=moment(q,'before');rel=moment(q,'release')
  state=before['fast'];hb=before['heartbeat'];s=rel['status'];reason=s['probe_waiting'];latest=rel['heartbeat']
  assert state['phase']=='normal'and not state['holding']and state['gate_ok'] and state['lease_write']['result']=='applied'
  assert s['phase']=='healthy' and not s['blocked']and s['last_probe_ok'] and s['heartbeat']['stale']
  assert rel['up']-state['updated_uptime']>4
  assert latest['fast_trip']==state['trip']and latest['fast_generation']==state['generation']
  assert hb['stamp']==state['stamp']and hb['native_session']==latest['native_session']
  actual[series].add(reason)
  inputs.append(dict(series=series,firmware=m['fw'],run=m['id'],variant=run['variant'],reason=reason,gates=remaining(rel),state=state,prior=hb,latest=latest,at=round(rel['up']*1000),snapshot=s,samples_sha256=sha(f.parent/'samples.json'),manifest_sha256=sha(manifest)))
assert actual['release']=={'fast_missing'}and actual['previous']=={'fast_missing','heartbeat','interval'}
assert collections.Counter(r['series']for r in inputs)=={'previous':27,'release':30}
code="""import { heartbeat_gap_until } from './fast-state.uc';
import { readfile as inputfile } from 'fs';
let input=json(inputfile('./replay.json'));
let test,state,generation,clock_revoke,gate_epoch,gate_until,boot_id,claimed,locked;
let run='private';
function readfile(k) {return k==run+'/control-generation' ? test.prior.generation : null;}
function read_json(k) {
 if (k==run+'/firewall.json') return {stamp:test.prior.stamp,epoch:test.prior.policy_epoch,instance:test.prior.policy_instance};
 if (k==run+'/heartbeat.json') return test.latest;
 return null;
}
function uptime_ms() { return test.at; }
function health_gate_remaining(ifs) {return test.gates[0];}
function heartbeat_gate_remaining(ifs) {return test.gates[1];}
function service_gate_remaining(ifs) {return test.gates[2];}
let firewall_lock={lock:function(mode){ if (mode=='u') locked=false; else locked=claimed; return claimed; }};
let native={session:function(req){return test.prior.native_session;}};
"""+function+"""
for (let row in input) {
 test=row;state=row.state;generation=state.generation;boot_id=row.prior.boot;clock_revoke=false;
 let h=row.prior,ctrl=h.generation;
 let c={stamp:state.stamp,native_session:h.native_session,native_hb:true,mode:'guard',
  services_watch:true,passwall_path:true,interfaces:['br-lan'],policy_epoch:h.policy_epoch,
  policy_instance:h.policy_instance,heartbeat_raw_stamp:h.raw_stamp};
 gate_epoch=join(':',[c.stamp,c.policy_epoch,c.policy_instance,ctrl]);
 gate_until=row.at+max(0,row.gates[2]||0)*1000;
 for (let reason in ['fast_missing','heartbeat','interval','path','policy','unrecognized']){
  for(let busy in [false,true]){
   let snapshot={...row.snapshot,probe_waiting:reason,control_generation:ctrl,native_session:c.native_session};
   let obs={up:int(row.at/1000),probe_ok:true,network_blocked:true,network_healthy:false,
    remote_ok:true,stale:false,resumed:false,same_binding:true};
   claimed=!busy;locked=false;
   let until=verify_service_gap(c,snapshot,ctrl,gate_epoch,obs);
   print(sprintf('%J\\n',[row.run,reason,busy,until,obs.delayed_heartbeat===true,obs.network_blocked,locked]));
  }
 }
}
"""
with tempfile.TemporaryDirectory(dir=w/'tmp')as temp:
 root=P(temp);shutil.copyfile(current/'fast-state.uc',root/'fast-state.uc')
 (root/'replay.uc').write_text(code);(root/'replay.json').write_text(json.dumps(inputs))
 res=sp.run(['ucode','replay.uc'],cwd=root,stdout=sp.PIPE,stderr=sp.PIPE)
 if res.returncode:print(res.stderr[:392]);raise ValueError('replay error')
 data=[json.loads(x)for x in res.stdout.splitlines()]
rows=[];seen=set()
for run,reason,busy,until,proof,blocked,locked in data:
 v,=[r for r in inputs if r['run']==run]
 key=run,reason,busy
 assert key not in seen and not locked
 seen.add(key)
 supported=reason in ('fast_missing','heartbeat','interval')and not busy
 expected=v['variant']in ('live','five','service')and supported
 expected_ttl=v['variant']in ('live','five')and supported
 assert proof==expected and blocked!=proof and (until is not None)==expected_ttl,(key,v['variant'],proof,blocked,until,expected)
 if expected_ttl:
  assert v['at']/1000<until<=v['at']/1000+v['gates'][2]
 rows.append(dict(series=v['series'],firmware=v['firmware'],variant=v['variant'],run=run,guest_reason=v['reason'],replay_reason=reason,lock_unavailable=busy,proof_accepted=proof,service_lifetime_accepted=bool(until),lease_end=until,evidence_sha256=v['samples_sha256'],manifest_sha256=v['manifest_sha256']))
assert len(rows)==len(inputs)*12
assert len({r['run'] for r in rows})==57
table('gap-reason-replay',rows)
save('gap-reason-coverage',dict(actual_release=sorted(actual['release']),actual_previous=sorted(actual['previous']),release_conditions=30,previous_conditions=27,function_sha256=hashlib.sha256(function.encode()).hexdigest(),module_sha256=sha(current/'fast-state.uc'),watcher_sha256=sha(current/'fast-watch.uc'),driver_sha256=hashlib.sha256(code.encode()).hexdigest(),replay_checks=len(rows),checks_on_release_inputs=360,scope='New delayed ticks at ages above four seconds must defer with fast_missing. The prior integer clock emitted three reasons in the same experiment. This offline replay evaluates the unchanged watcher function against kernel times and heartbeat receipts, with deterministic lock, session and policy inputs. These replays do not add firmware passes.'))
print('guest waiting reasons',dict(actual),'offline cross-checks',len(rows))
