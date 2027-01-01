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
def trial(group,num):
 r=read(o/'campaigns'/group/'progress.json')[num]
 assert r['index']==num and r['args']==['is24','client_pair','hpt']
 return o/'runs'/r['ref']
def mode_check(d,mode,expected):
 e=d/'evidence';grp=e/'client-pair'/mode
 p=read(e/'native-client-pair-result.json')
 t=read(grp/'integration.json')
 v=p['modes'][mode]
 assert v['assertion_script_sha256']==sha(w/'src/tests/native_client_guard.py')
 assert p['case']==t['case']=='hpt' and p['mode_order']==['public','web']
 if mode=='public' and not expected:
  assert p['modes']['web']['status']=='needs-fresh' and p['reset']['status']=='failed' and p['reset']['after_public']=='failed'
  assert 'baseline did not settle' in log(e,'test')
 else:assert p['reset']['status']=='verified'
 assert v['test_processes_drained'] and v['process_group_drained'] and not v['timed_out']
 assert v['checks']==len(t['checks']) and v['ok']==t['ok']==expected
 if expected:
  assert v['status']=='passed' and v['exit']==0 and v['coverage_scope']=='full' and v['checks']>=33
  assert all(check in ' '.join(t['checks'])for check in ('native client stop blocks','native client restart completes stable','TCP/UDP IPv4/IPv6 forwarding'))
 else:
  failure=log(grp,'guest')
  assert v['status']=='failed' and v['exit']==1 and v['checks']==28
  assert "Command '('/etc/init.d/homeproxy', 'stop')' returned non-zero exit status 1." in failure
  assert 'stable monitoring returns to normal mode' in t['checks'][-1]
 return dict(run=d.name,mode=mode,passed=expected,checks=v['checks'],code=v['exit'],drained=v['test_processes_drained'],assertions_sha256=v['assertion_script_sha256'],log_sha256=sha(grp/'guest.log'),result_sha256=sha(grp/'integration.json'))
def check(d,ok):
 m=read(d/'manifest.json')
 assert m['id']==d.name and m['fw']=='is24' and m['combo']=='hpt' and m['test']=='client_pair'
 assert m['powered_off'] and m['stopped'] and m['status']==0 and m['kvm']['enabled']
 assert P(m['base'])==w/'vm/v14/prepared/is24-guard.qcow2'
 assert m['ok']==ok and m['test_rc']==int(not ok)
 assert not m.get('capture_error')and not m.get('export_error')
 assert 'luci-app-homeproxy - 1790927939~fadaa67' in log(d/'evidence','client-install')
 return m
initial=trial('compat',14)
check(initial,False)
plain=[mode_check(initial,'public',True),mode_check(initial,'web',False)]
for i in range(2):
 d=trial('clientRetryIsHpt',i)
 check(d,True)
 plain.extend(mode_check(d,mode,True)for mode in ('public','web'))
assert len(plain)==6 and sum(not x['passed']for x in plain)==1
print('initial and rerun',[(p['checks'],p['passed'])for p in plain])
if os.getenv('PAIR_ONLY'):sys.exit(0)
rows=[];events=[];success=[];busy=[]
for f in sorted((o/'home24-pair').glob('*/manifest.json')):
 d=f.parent;e=d/'evidence'
 if os.getenv('INTERIM') and not read(f).get('stopped'):continue
 ok=read(f)['ok']
 m=check(d,ok)
 p=read(e/'native-client-pair-result.json')
 assert p['ok']==ok
 assert m['observer_sha256']==sha(w/'bin/homePairGuest14.py') and m['trace-setup_rc']==0
 t=read(e/'observed-identity.json')
 assert t['client']==read(o/'results/homeproxy-natural-summary.json')['client_sha256']
 assert t['ip']==read(o/'results/homeproxy-natural-summary.json')['ip_sha256']
 assert t['pair']==sha(w/'src/tests/native_client_pair.py') and t['guard']==sha(w/'src/tests/native_client_guard.py')
 obs=e/'stop-observed.tsv'
 stops=collections.Counter()
 for line in obs.read_text().splitlines():
  pid,at,mode,rc,remaining=line.split()
  assert mode in ('public','web') and int(pid)>1 and float(at)>0
  errfile=e/('ip-stop-'+pid+'.err');err=errfile.read_text()
  assert remaining in ('0','1')
  if int(rc)!=0:
   assert int(rc)==1 and not ok and remaining=='1' and err.strip()=='ioctl(TUNSETIFF): Resource busy'
   assert p['modes'][mode]['status']=='failed'
   busy.append((d.name,mode))
  else:
   assert not err.strip() and p['modes'][mode]['status']=='passed'
  stops[mode]+=1
  events.append(dict(run=d.name,mode=mode,elapsed_s=at,command_exit=int(rc),attached_when_returned=(remaining=='1'),resource_busy=bool(err.strip()),message_sha256=sha(errfile),evidence_sha256=sha(obs)))
 if ok:success.append(d.name)
 else:assert sum(a[0]==d.name for a in busy)==1
 for mode in ('public','web'):
  if p['modes'][mode]['status']=='needs-fresh':
   assert mode=='web' and not ok and stops[mode]==0
   continue
  assert stops[mode]==1
  rows.append(dict(**mode_check(d,mode,p['modes'][mode]['status']=='passed'),traced_stops=stops[mode],observer_sha256=t['wrapper']))
print('complete instrumented pairs',len(success),'busy',busy)
if os.getenv('INTERIM'):sys.exit(0)
assert len(success)>=3 and len(busy)>=1 and len(rows)==len(events) and len(events)>=7
assert ('is24-pair-observe-sample-b65ad7','public')in busy
assert all(any(z>r and z!=r for z in success) for r,_ in busy)
table('homeproxy-client-reruns',plain)
table('homeproxy-client-instrumented',rows)
table('homeproxy-client-stops',events)
save('homeproxy-client-summary',dict(initial_run=initial.name,original_stop_exit=1,initial_public_checks=plain[0]['checks'],initial_web_checks=plain[1]['checks'],confirmed_reruns=2,confirmed_rerun_mode_checks=sum(r['checks']for r in plain[2:]),instrumented_trials=len(success),instrumented_mode_checks=sum(r['checks']for r in rows if r['run']in success),instrumented_busy=len(busy),additional_runs_with_partial_coverage=len(busy),observed_deletions=len(events),exact_initial_cause_known=False))
print('client pair traced',len(rows),len(events),'seen deletions')
