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

trial=os.getenv('INTERIM')
lab=P(os.environ['PRIOR'])/'artifacts/v12' if trial else o
results=lab/'results'
def rows(n):return list(csv.DictReader((results/(n+'.csv')).open(encoding='utf-8-sig')))
def check(s):
 p=dest/(s+'.csv');assert p.is_file()
 return p.name
def total(a,k):return sum(int(r[k])for r in a)
residual=[];bugs=[]
def add(key,step,seen,corrected,validation,items):
 assert key not in {v['case']for v in bugs}
 bugs.append(dict(case=key,trigger=step,prior_observation=seen,release_check=corrected,method=validation,evidence=' '.join([check(m) for m in items])))
for stem in ('ow24','ow25'):
 for earlier,folder in [(True,P(os.environ['PRIOR'])/'artifacts/v8'),(False,lab)]:
  paths=[p for p in (folder/'runs').glob(stem+'-residual-*/manifest.json') if read(p).get('ok')]
  assert len(paths)==1
  item=paths[0];m=read(item)
  assert m['fw']==stem and m['role']=='residual'and m['kvm']['enabled'] and m['stopped'] and m['powered_off'] and m['status']==0
  log=item.parent/'residual.log';text=log.read_text()
  states={k:tuple([v,t]) for k,v,t in re.findall(r'(?m)^(clean|path|both|update|recovered) (off|unverified) (True|False) ',text)}
  assert states['clean']==states['recovered']==('off','False')
  assert states['path']==(('off','False')if earlier else ('unverified','True')),states
  assert states['both'][0]==states['update'][0]=='unverified'
  assert 'PASS cleanup preserves foreign tables'in text
  if not earlier:assert 'PASS disabled reads avoid external nft calls'in text
  residual.append(dict(firmware=stem,build=folder.name,run=m['id'],isolated_path=states['path'][0],cleanup_pending=states['path'][1],confirmed_off=states['recovered'][0],unrelated_preserved=True,manifest_sha256=sha(item),log_sha256=sha(log)))
if not trial:table('residual-confirmation',residual)
if not trial:add('path-only','Only the private path table remains','Off reported with an owned table still present','Pending cleanup until all owned tables have gone','OpenWrt 24 and 25 KVM',['residual-confirmation'])
setup=rows('setup-contention')
fw={'ow24','ow25','im24','im25','is24','is25'}
assert len(setup)==14 and set(r['firmware']for r in setup)==fw
assert all(int(q['conflict_controls'])>=10 and q['commit_preserved']==q['draft_preserved']=='True' for q in setup)
before=csvs('previous-round-setup')
for stage in ('preflight','rollback'):
 obs=[q for q in before if q['stage']==stage]
 assert len(obs)==1 and obs[0]['decision']=='rolled_back' and obs[0]['latest_preserved']=='False'and obs[0]['restored_old']=='True'
 if not trial:add('setup-'+stage,'Concurrent configuration write during '+stage,'Earlier settings replaced a newer change','New settings retained and confirmed separately','Six KVM firmware images',['previous-round-setup','setup-contention'])
sc=csvs('private-scope-validation')
a=[r for r in sc if r['build']=='v12' and r['group']=='policyCycle']
b=[r for r in sc if r['build']=='v14' and r['group']=='policyCycle']
assert len(a)==len(b)==2 and total(a,'read_errors')>0 and total(b,'read_errors')==0 and total(a,'cycles')==total(b,'cycles')==24
assert total(b,'clean_off_samples')==144
add('retired-read','Disabling while private table reads complete','Retired work reported missing sets as live errors','No missing-set errors across 24 cycles and 144 checks after shutdown','OpenWrt 24 and 25 KVM',['private-scope-validation','on-off-comparisons'])
pair=csvs('delayed-policy-controls')
assert len(pair)==36
for name in ('delayed','paused'):
 for k in ('earlier','release'):
  block=[t for t in pair if t['case']==name and t['build']==k]
  assert len(block)==2 and all(v['simulated_nft']=='True' and (v['recorded']=='True')==(k=='earlier')for v in block)
  assert min(float(t['critical_section_s'])for t in block)>(2 if name=='paused'else 1)
assert all(r['recorded']=='True' for r in pair if r['case']in ('brief','clear','deny'))
add('expired-grant','Waiting or pausing a writer after staging a timed grant','Delayed relative timeout still submitted','Stale grant abandoned. Timely writes and explicit removal still submitted','Ucode and file locks with a simulated nft command',['delayed-policy-controls'])
g=csvs('prior-decision-controls')
assert len(g)==20
for t in g:
 early=t['build']=='earlier'
 if t['scenario'] in ('wrong_epoch','missing'):assert (t['repair']=='False')==early==(t['previous_eligible_110s']=='True')
 if t['scenario']=='busy_clear':assert (t['previous_eligible_135s']=='True')==early==(t['grace_requested']=='True')
 if t['scenario']=='busy_verify':assert t['previous_eligible_135s']=='True'
 assert t['previous_eligible_150s']=='False'
rec=csvs('firmware-scope-recovery')
assert len(rec)==6 and all(t['restored']=='True'for t in rec)
add('scope-repair','Missing, mismatched or incomplete scope metadata','No repair request on a missing or mismatched baseline','All three cases rebuilt a new verified generation on both systems','Ucode controls and OpenWrt 24 and 25 KVM',['prior-decision-controls','firmware-scope-recovery'])
add('stale-after-failure','Clearing a failed decision while the firewall lock stays busy','Expired audit still eligible for grace at 135 seconds','Previous decision rejected after failed verification. Normal busy grace retained','Actual Lua decision code with simulated file state and a contended lock',['prior-decision-controls','delayed-policy-controls'])
obs=[]
for log,stage,expected in [('diffctrl-13-paired_lock13','Pause alignment','AssertionError:'),('pair-13-pair2_13','Wait channel assumption','poll_schedule_timeout')]:
 f=P(os.environ['PRIOR'])/'logs'/(log+'.log')
 assert expected in f.read_text()
 obs.append(dict(stage=stage,complete=False,sha256=sha(f)))
record=dict(test_only=True,previous_lab_trials=obs,paired_driver=sha(w/'bin/pair3_13.py'),paired_checks=len(pair),lua_driver=sha(w/'bin/prior_decision13.py'),lua_checks=len(g),repeated_in_both_orders=True,simulated_nft=True)
if not trial:
 assert len(bugs)==7
 host=rows('udp-parallel-reply')
 assert len(host)==16 and len([t for t in host if t['candidate']=='updated' and t['ok']=='True'])==5
 assert len([t for t in host if t['candidate']=='previous' and t['ok']=='True'])==2
 add('late-first-reply','First response arrives while a second local relay starts','Three original replies were lost during a second greeting, port read or silent close','The first reply is still checked within the same deadline. Invalid responses and explicit denials fail.','Local loopback comparison and ten target module runs',['udp-parallel-reply','builds'])
 assert len(rows('tun-installed'))==6 and len(rows('tun-owner-lifecycle'))==8
 add('tun-cache','The TUN owner identity repeatedly changes','Old fdinfo paths accumulated after the previous process exited','Keep the current owner and discard closed entries while reusing valid paths.','OpenWrt interpreters and six installed pressure runs',['tun-owner-lifecycle','tun-installed'])
 assert len(bugs)==9
 table('fixed-regressions',bugs)
 save('policy-test-repetitions',record)
print('verified',len(bugs),'comparison groups')
