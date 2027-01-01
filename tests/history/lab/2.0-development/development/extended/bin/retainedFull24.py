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



partial=os.getenv('INTERIM')
def lines(f):return [json.loads(l) for l in f.read_bytes().splitlines()]
def query(group):
 p=o/'campaigns'/group/'progress.json'
 for r in read(p):
  if r['state'] in ('running','queued'):
   assert partial,group
   continue
  key=group+'/%03d'%r['index'];d=o/'runs'/r['ref'];f=d/'manifest.json';m=read(f);e=d/'evidence'
  assert m['id']==r['ref'] and m['fw']==r['args'][0]and m['test']=='legacy_lifecycle'
  assert m['powered_off']and m['status']==0 and m['stopped']and not m.get('export_error')and m['kvm']['enabled'] and m['integrity_rc']==0
  assert (r['state']=='passed')==m['ok']==(not r['rc'])
  yield key,e,m,sha(f)
vintage=[]
for key,e,m,digest in query('preserveA24'):
 assert m['tester_sha256']==sha(w/'opt/proto/preserveTrace24.py')
 f=e/'config-checks.jsonl';v=lines(f)
 n={r['step']:r for r in v}
 start=n['before-uninstall'];end=n['after-uninstall']
 assert start['exists'] and 'confirmed'in start['setup']
 lost=not end['exists'];ok=m['ok']
 assert lost!=ok
 if lost:assert "can't open '/etc/config/proxy_guard'"in log(e,'test')
 else:assert start['sha256']==end['sha256']
 vintage.append(dict(firmware=m['fw'],job=key,run=m['id'],pass_all=ok,pending_at_snapshot='pending.json'in start['setup'],active_before=start['sha256'],active_after=end.get('sha256',''),file_absent_after_package_removal=lost,explicit_confirmation=False,checks_sha256=sha(f),manifest_sha256=digest))
assert len(vintage)==4
table('legacy-uninstall-timing',vintage)
with (dest/'builds.csv').open(encoding='utf-8-sig')as f:pkgs={r['sha256']for r in csv.DictReader(f)if r['architecture']=='x86_64'}
assert len(pkgs)==2
accepted=set();records=[];failures=[];info=[]
required=set(itertools.product(('ow24','ow25','im24','im25','is24','is25'),('accepted','initial','custom','superseded')))
for f in sorted((o/'campaigns').glob('receipt24*/progress.json')):
 for key,e,m,digest in query(f.parent.name):
  follow=m['tester_sha256']==sha(w/'opt/proto/preserveFollow24.py')
  amended=follow or m['tester_sha256']==sha(w/'opt/proto/preserveSync24.py')
  assert amended or m['tester_sha256']==sha(w/'opt/proto/preserveProof24.py')
  fw=m['fw'];kind=m['proof_kind'];requested=(fw,kind)
  assert requested in required
  if amended:assert kind=='superseded'
  profile=e/'retained.json';success=m['ok'];has=profile.is_file()
  if not success:failures.append((requested,m['end']))
  assert has or not success
  base=dict(firmware=fw,job=key,run=m['id'],scenario=kind,test_ok=success,started=m['start'],ended=m['end'],evidence_available=has,manifest_sha256=digest,log_sha256=sha(e/'test.log'),test_sha256=m['tester_sha256'])
  base['check_version']='verify-retry' if follow else 'verify-before-edit' if amended else 'initial'
  base['failure_stage']='' if success else 'post-uninstall' if has else 'before-result'
  if not success and not has and 'assert s[\'enforcement\']in (\'blocked\',\'allowing\')'in log(e,'test'):
   assert not amended and kind=='superseded'
   before=lines(e/'receipt-types.jsonl')[-1]
   assert before['stage']=='before-uninstall'and before['active']not in (before['confirmed'],before.get('candidate'))
   base['failure_stage']='precheck-after-newer-edit'
  info.append(base)
  if not has:continue
  v=read(profile)
  assert v['sha256']in pkgs and kind==v['kind']and v['found']==v['after']['active']
  rcp=lines(e/'receipt-types.jsonl')
  assert rcp[0]['stage']=='before-enable'and v['before'] in rcp and rcp[-1]==v['after']
  if follow:
   first=v['first_attempt'];assert first==read(e/'attempt-order.json')
   assert first['first_retained']and next(x for x in rcp if x['stage']=='first-uninstall')['active']==v['expected']
   if first['retried']:
    assert first['first_exit']==255 and first['first_installed']and v['package_manager']=='opkg'
    assert 'prerm' in log(e,'uninstall-stdout')and 'failed'in log(e,'uninstall-stdout')
    observed=next(x for x in rcp if x['stage']=='newer-confirmed')
    assert not observed['pending'] and observed['confirmed']==observed['active']==v['expected'] and (e/'retry-stdout.log').exists()
   else:assert first['first_exit']==0 and not first['first_installed']
  if not success and amended and v['removal_status']==255:
   assert v['found']==v['expected'] and v['package_manager']=='opkg' and 'prerm' in log(e,'uninstall-stdout') 
   base['failure_stage']='package-preserved-on-edit-conflict'
  assert rcp[0]['confirmed']==v['baseline']and v['before']['stage']=='before-uninstall'
  if success:
   assert v['removal_status']==0 and 'PASS uninstall receipts and filesystem match'in log(e,'test')
   assert v['before']['pending']==(kind!='accepted')or kind=='superseded'
   assert not v['after']['pending']and not v['after']['confirmed']
   if kind=='accepted':
    assert v['found']==v['expected']==v['before']['confirmed']==v['trial'] and v['trial']!=v['pristine']
   else:
    assert rcp[1]['pending']and rcp[1]['phase']=='confirming' and rcp[1]['candidate']==v['trial'] and rcp[1]['previous']==v['baseline']
    if kind=='initial':assert v['expected']==v['baseline']==v['pristine']and v['found']in (v['pristine'],None)
    if kind=='custom':assert v['expected']==v['found']==v['baseline']and v['baseline']!=v['pristine']
    if kind=='superseded':
     assert v['expected']==v['found']==v['before']['active']and v['expected']not in (v['trial'],v['baseline'],v['pristine'])
     if amended:
      assert v['before_edit']in ('blocked','allowing')and v['before']['pending']and v['phase']=='unverified'
      assert v['edited']==sha(e/'edited-state.json')
      state=read(e/'edited-state.json')
      assert state['firewall_present']and state['firewall_error']and state['enforcement']=='unverified'
   accepted.add(requested)
  records.append(dict(**base,manager=v['package_manager'],initial_rc=v.get('first_attempt',{}).get('first_exit',v['removal_status']),after_confirmation_retry=bool(v.get('first_attempt',{}).get('retried')),pending_at_removal=v['before']['pending'],uninstall_rc=v['removal_status'],state=v['phase'],factory=v['pristine'],confirmed_baseline=v['baseline'],trial=v['trial'],before=v['before']['active'],expected=v['expected'],found=v['found']or'',receipt_sha256=sha(profile),archive_sha256=v['sha256']))
print('confirmed scenarios',len(accepted),'attempts',len(info),'reviews',failures,'missing',sorted(required-accepted)[:5])
if partial:sys.exit()
assert required==accepted
for (fw,kind),end in failures:
 assert any(r['firmware']==fw and r['scenario']==kind and r['test_ok']and r['started']>end for r in records)
table('uninstall-receipts',records)
table('uninstall-receipt-attempts',info)
save('uninstall-validation',dict(distinct=len(accepted),runs=len(info),blocked_before_reconfirmation=sum(x['failure_stage']=='package-preserved-on-edit-conflict'for x in info),post_confirmation_retries=sum(x['after_confirmation_retry']for x in records),failed_attempts=len(failures),missing_default=sum(r['scenario']=='initial'and not r['found']for r in records),precheck_failures=sum(x['failure_stage']=='precheck-after-newer-edit'for x in info),legacy_unconfirmed_attempts=len(vintage),legacy_missing=sum(r['file_absent_after_package_removal']for r in vintage),firmware_count=6,scope='A direct config commit without confirmation can race the setup watcher. Four independently tested states per firmware cover a confirmed protection setting, a tentative change over a customized baseline, a tentative change over the factory default, and a newer independent edit. Removal of an unmodified factory default is allowed only for the last confirmed factory baseline. The legacy timing sample is taken before invocation of the package manager.'))
