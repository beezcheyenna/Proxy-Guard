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
   assert f.parent.name=='ow25-reduced-client_pair-p2s-sample-d990c5'
   assert m['kvm']['enabled']and m['powered_off']and m['status']==0 and not m.get('capture_error') and not m.get('export_error')
   assert m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='256'
   data=f.parent/'evidence';modes=read(data/'native-client-pair-result.json')['modes']
   assert modes['public']['status']=='passed' and modes['public']['checks']==33
   assert modes['web']['status']=='failed'and modes['web']['checks']==27
   web=data/'client-pair/web';log=read(web/'integration.json')
   assert '60 seconds of stable monitoring returns to normal mode' in log['error']
   timeline=observations(web/'pg-native-status-history.jsonl')
   tail=[r for r in timeline if r['observed_monotonic']>=310]
   before,after=max(zip(tail,tail[1:]),key=lambda z:z[1]['observed_monotonic']-z[0]['observed_monotonic'])
   gap=after['observed_monotonic']-before['observed_monotonic']
   assert gap>5 and before['status']['fast_watch']['stable_elapsed']==59
   blocked=next(t for t in timeline if t['observed_monotonic']>after['observed_monotonic'] and t['status']['enforcement']=='blocked')
   fw=blocked['status']['fast_watch'];p=blocked['status']['probes']
   assert p[0]['ok'] and p[0]['http_code']==204 and not p[1]['ok'] and p[1]['curl_code']==56 and p[1]['http_code']==0
   assert fw['stable_elapsed']==0 and fw['holding']and fw['phase']=='delay'and fw['wait_remaining']==15
   assert timeline[-1]['status']['last_probe_ok']and timeline[-1]['status']['enforcement']=='allowing' and timeline[-1]['status']['fast_watch']['phase']=='sensitive'
   events=observations(data/'runtime/fast-events.jsonl')[-3:]
   assert [z['event'] for z in events]==['fast_blocked','fast_sensitive','fast_restored']
   assert [z['recorded_uptime']for z in events]==[375,390,391]
   assert any('curl=56, HTTP=0, 4628ms' in t.get('message','')for t in observations(data/'runtime/events.jsonl'))
   assert not re.search('killed process|out of memory|segfault|oom-killer',(data/'system.log').read_text(errors='replace'),re.I)
   initial.append(dict(run=m['id'],firmware=m['fw'],client=m['combo'],firmware_memory_MiB=256,vcpu=1,public_checks=33,web_checks_before_failure=27,web_completed=False,stable_elapsed_before_gap=59,observation_gap_s=round(gap,5),first_target_http=204,second_target_http=0,curl_code=56,failed_probe_ms=4628,recovery_clock_seconds=[z['recorded_uptime']for z in events],status_before_test_ended='allowing, sensitive',observed='A second HTTPS interruption restarted qualification. The initial 80 s assertion could not observe a further 60 s of stability.',root_cause='Transport interruption with a concurrent sample gap. Underlying cause not established.',timeline_sha256=sha(web/'pg-native-status-history.jsonl'),events_sha256=sha(data/'runtime/fast-events.jsonl'),probe_sha256=sha(data/'runtime/events.jsonl'),result_sha256=sha(web/'integration.json')))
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
retests=[v for v in small if v['firmware']=='ow25'and v['client']=='p2s']
assert len(retests)==2
initial[0]['same_profile_unaltered_retests']=[r['run'] for r in retests]
write('x86-reduced-observations',initial)
table('x86-reduced-rechecks',retests)
small=[v for v in small if v not in retests[1:]]
assert len(small)==4;table('x86-reduced',small)
assert {(r['client'],r['firmware'])for r in small}=={(c,f)for c in ('p2s','pws')for f in ('ow24','ow25')}
print('RAM test runs',len(small),'checks',sum(r['checks']for r in small))
