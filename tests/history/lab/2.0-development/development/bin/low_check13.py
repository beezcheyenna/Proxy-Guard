if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,csv,collections,re
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
def table(n,v):
 with (d/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as h:
  c=csv.DictWriter(h,list(v[0]));c.writeheader();c.writerows(v)
initial=[]
def observations(p):return [json.loads(l)for l in p.read_bytes().splitlines()if l]
def low_memory():
 for f in sorted(o.glob('x86-reduced/*/manifest.json')):
  m=read(f)
  if not m.get('stopped'):continue
  if not m['ok']:
   assert f.parent.name=='ow24-reduced-client_pair-pws-sample-0425e5' and m['fw']=='ow24'and m['combo']=='pws'
   assert m['test_rc']==1 and m['failure_phase']=='test' and m['powered_off'] and m['status']==0 and m['kvm']['enabled']
   assert m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='256'
   e=f.parent/'evidence';guest=e/'client-pair/web';p=read(e/'native-client-pair-result.json')
   assert p['modes']['public']['ok'] and p['modes']['public']['checks']==33
   assert p['modes']['web']['checks']==24 and p['modes']['web']['exit']==1 and not p['modes']['web']['ok'] and not p['modes']['web']['timed_out']
   assert (guest/'guest.log').read_text().strip().endswith('AssertionError: sensitive failure stays in a blocking recovery phase')
   assert not re.search('killed process|out of memory|segfault|oom-killer',(e/'system.log').read_text(errors='replace'),re.I)
   history=guest/'pg-native-status-history.jsonl';trace=observations(history)
   before,after=[read(guest/z)for z in ('pg-first-blocked-status.json','pg-completed-failure-status.json')]
   assert [r['status']for r in trace[-2:]]==[before,after]
   assert before['enforcement']==after['enforcement']=='blocked' and before['phase']==after['phase']=='blocked'
   assert not before['last_probe_ok'] and not after['last_probe_ok']
   assert before['fast_watch']['phase']=='sensitive' and after['fast_watch']==dict(enabled=True,stale=True)
   assert after['reason']=='快速检查尚未就绪，保持外网阻断'
   state=read(e/'runtime/status.json');fast=read(e/'runtime/fast.json');fw=read(e/'runtime/firewall.json')
   assert state['config_stamp']==fast['stamp']==fw['stamp']
   assert before['last_probe_id']==after['last_probe_id']==state['last_probe_id']
   assert not fast['stale'] and fast['holding'] and fast['phase']==state['probe_waiting']=='delay' and state['phase']=='blocked'
   delta=fast['updated_uptime']-trace[-1]['observed_monotonic'];assert 0<delta<2
   initial.append(dict(firmware='ow24',client='pws',mode='web',mem_mib=256,vCPU=1,run=m['id'],failed_assertion='sensitive failure stays in a blocking recovery phase',status_at_failure=after['enforcement'],unavailable_field='fast_watch.phase',marked_stale=True,including_final_probe=after['last_probe_id'],saved_runtime_phase=fast['phase'],saved_runtime_uptime=fast['updated_uptime'],last_status_observed_time=trace[-1]['observed_monotonic'],oom_observed=False,history_sha256=sha(history),fast_sha256=sha(e/'runtime/fast.json'),supervision_sha256=sha(e/'runtime/supervision.json'),failed_log_sha256=sha(guest/'guest.log')))
   continue
  assert m['kvm']['enabled'] and m['powered_off'] and m['status']==0 and m['ok'] and not any(m.get(k)for k in ['error','capture_error','export_error']),f.parent.name
  yield f.parent.name,m,f.parent/'evidence'
small=[]
for r,m,e in low_memory():
 assert m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='256'
 a,b=[(e.parent/name).read_text()for name in ('low-before.log','low-after.log')]
 ram=[int(re.search(r'MemAvailable:\s+(\d+)',log)[1])for log in [a,b]]
 assert max(ram)<256*1024 and min(ram)>0 and 0<int(re.search(r'MemTotal:\s+(\d+)',a)[1])<=256*1024
 f=e/'native-client-pair-result.json'
 t=read(f);assert t['ok']and t['case']==m['combo'] and t['reset']['status']=='verified' and set(t['modes'])=={'web','public'}
 total=0
 for k,v in t['modes'].items():
  st=read(e/'client-pair'/k/'integration.json')
  assert st['ok'] and len(st['checks'])==v['checks']>=30 and v['coverage_scope']=='full' and v['test_processes_drained']
  total+=len(st['checks'])
 assert not re.search('killed process|out of memory|segfault|oom-killer',(e/'system.log').read_text(errors='replace'),re.I)
 small.append(dict(firmware=m['fw'],client=m['combo'],run=m['id'],mem_mib=256,vCPU=1,available_start_kib=ram[0],available_end_kib=ram[1],modes=2,checks=total,proof_sha256=sha(f)))
assert len(initial)==1
print('initial',len(initial),'complete',[(z['firmware'],z['client'],z['checks']) for z in small])
if os.environ.get('INTERIM'):quit()
matrix={k:[v for v in small if (v['firmware'],v['client'])==k]for k in [('ow24','p2s'),('ow24','pws'),('ow25','p2s'),('ow25','pws')]}
assert [len(v)for v in matrix.values()]==[1,2,3,1] and sum(map(len,matrix.values()))==len(small)
repeat=matrix[('ow24','pws')]
assert all(q['run']>initial[0]['run'] and q['checks']==66 for q in repeat)
initial[0]['unchanged_passing_repeats']=[q['run']for q in repeat]
write('x86-reduced-observations',initial)
table('x86-reduced-rechecks',[v for group in matrix.values()for v in group[1:]])
small=[q[0]for q in matrix.values()]
assert len(small)==4;table('x86-reduced',small)
assert {(r['client'],r['firmware'])for r in small}=={(c,f)for c in ('p2s','pws')for f in ('ow24','ow25')}
print('RAM test runs',len(small),'checks',sum(r['checks']for r in small))
