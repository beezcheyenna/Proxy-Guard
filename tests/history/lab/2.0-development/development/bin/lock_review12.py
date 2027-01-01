if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v12'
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

before=w/'build/src-v12/tests/native_permit.sh'
after=w/'src/tests/native_permit.sh'
assert sha(after)==sha(w/'opt/proto/permit12b.sh')!=sha(before)
def check(p,want=True):
 v=read(p/'manifest.json')
 assert bool(v.get('ok'))==want and v['stopped'] and v['powered_off'] and v['status']==0,p.name
 assert not any(v.get(k)for k in ['capture_error','error','export_error'])
 return v
init,=(o/'arm-initial').iterdir()
m=check(init,False);failure=(init/'install.log').read_text()
assert m['cpu']=='cortex-a76' and m['fw']=='arm25' and 'PASS disabled' in failure
assert 'stdin:18: assertion failed!' in failure and 'stdin:20: in main chunk' in failure
same=sorted((o/'arm').glob('arm25-fullv12a76-*'))
assert len(same)==2
other,end=map(check,same)
assert all(other[k]==m[k]for k in ['cpu','sha256','fw','base_sha256'])
assert 'PASS ARM native timed permit aarch64_cortex-a76' in (same[0]/'install.log').read_text() and (same[1]/'uninstall.log').stat().st_size>0
observations=[]
for d in sorted((o/'lock-control').iterdir()):
 a=check(d);assert a['kvm']['enabled'] and a['before_sha256']==sha(before) and a['permit12b.sh']==sha(after)
 assert a['permit-control12.py']==sha(w/'opt/proto/permit-control12.py')
 p=d/'proof.log'
 cases=[json.loads(s)for s in p.read_text().splitlines()if s.startswith('{"candidate":')]
 assert len(cases)==4 and 'PASS reproducible busy lock' in p.read_text()
 before_held,brief,held,normal=cases
 assert not before_held['candidate']and before_held['exit'] and 'stdin:18: assertion failed!'in p.read_text()
 assert all(t['candidate']for t in cases[1:])
 assert brief['exit']==normal['exit']==0 and held['exit'] and held['seconds']>=9.95
 assert 'fw4 lock unavailable for native permit tests' in p.read_text()
 observations.append(dict(firmware=a['fw'],run=d.name,previous_assertion_reproduced=True,released_hold_s=2.35,released_lock_passed=True,sustained_hold_failed_as_expected=True,wait_s=held['seconds'],ordinary_passed=True,cleanup_verified=True,proof_sha256=sha(p)))
assert len(observations)==6 and len(set(x['firmware']for x in observations))==6
table('permit-lock-controls',observations)
fresh=[]
for x in sorted((o/'modules-permit').iterdir()):
 a=check(x);fw=a['fw'];rel=fw[-2:]
 assert fw in ('ow24','ow25') and a['kvm']['enabled']
 media=w/'build'/('media-'+rel+'-permitb')
 assert sha(media/'tests/native_permit.sh')==sha(after)
 assert 'PASS atomic timed ifname grants' in (x/'units.log').read_text()
 results={n:sha(x/(n+'.log'))for n in ['units','lock','more-ucode','auxiliary']}
 fresh.append(dict(firmware=fw,run=a['id'],verification=results))
assert len(fresh)==2 and {x['firmware']for x in fresh}=={'ow24','ow25'}
save('permit-test-update',dict(initial_musl_build='25-aarch64_cortex-a76',initial_run=m['id'],first_install_successful=True,first_failing_operation='test assumed immediate access to the fw4 lock',first_log_sha256=sha(init/'install.log'),identical_image_retry=[x.name for x in same],identical_image_success=True,firmwares=len(observations),prior_test_sha256=sha(before),test_sha256=sha(after),only_source_update='tests/native_permit.sh',x86_complete_modules=fresh))
print('x86 modules and controls verified',len(fresh),len(observations))
if os.getenv('INTERIM'):exit(0)
more=[]
for ver in ('24','25'):
 for family in ('g','a53','a72','a76'):
  aa,bb=sorted((o/'arm-permit').glob('arm'+ver+'-fullv12b'+family+'-*'))
  boot=check(aa);reboot=check(bb)
  arch='aarch64_generic' if family=='g' else 'aarch64_cortex-'+family
  assert boot['cpu']==reboot['cpu']==('cortex-a53' if family=='g' else 'cortex-'+family)
  assert 'PASS ARM native timed permit '+arch in (aa/'install.log').read_text() and 'PASS atomic timed ifname grants' in (aa/'install.log').read_text()
  assert '2.0.0' in (bb/'boot.log').read_text() and (bb/'uninstall.log').stat().st_size>0
  media=w/'build'/('arm-'+ver+'-v12b'+family)
  assert sha(media/'native_permit.sh')==sha(after)
  pkg=next((o/'final-set').glob('*'+arch+('.ipk' if ver=='24' else '.apk')))
  assert sha(media/pkg.name)==sha(pkg)
  assert boot['sha256']==reboot['sha256']==sha(w/'vm/base'/('arm-'+ver+'-v12b'+family+'.raw'))
  more.append(dict(series=ver,architecture=arch,virtualization='TCG',cpu=boot['cpu'],updated_test=True,installed=True,permit=True,rebooted=True,uninstalled=True,install=boot['id'],reboot=reboot['id'],binary_package_sha256=sha(pkg),proof_sha256=sha(aa/'install.log'),reboot_sha256=sha(bb/'boot.log'),removal_sha256=sha(bb/'uninstall.log')))
assert len(more)==8
table('arm-permit-confirmation',more)
print('ARM reboot + permits',len(more))
