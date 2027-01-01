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

import time,tempfile,fcntl,subprocess as sp
before=P(os.environ['PRIOR'])/'build/src-v13/tests/orphan_fixture.sh';after=w/'src/tests/orphan_fixture.sh'
old=before.read_text();new=after.read_text()
oldcheck=re.findall(r"ucode -e '([^']+)' \"\$child\"",old)
assert len(oldcheck)==2 and all(s in new for s in oldcheck)
assert new.count('stop_fixture_process "')==2 and new.count('assert(!f.lock("xn"))')==2
helper=re.search(r"stop_fixture_process\(\) \{(.*?)\n}",new,re.S)[1]
wait=re.search(r"ucode -e '([^']+)' \"\$1\"",helper,re.S)[1]
assert 'kill -STOP "$1"'in helper
for rel in ('24','25'):
 disk=w/'vm/base'/('driver-'+rel+'-v14.raw')
 assert disk.is_file() and (P(os.environ['v'])/'base'/('driver-'+rel+'.raw')).resolve()==disk
 assert sp.check_output(['debugfs','-R','cat tests/orphan_fixture.sh',str(disk)],stderr=sp.DEVNULL)==after.read_bytes()
 assert sha(after)==sha(w/'build'/('media-'+rel+'-v14')/'tests'/after.name)
prior=P(os.environ['PRIOR'])/'artifacts/v13'
oldmeta=read(prior/'final-set.json');newmeta=read(prior/'release-b.json')
assert oldmeta['source_digest']==newmeta['snapshot_digest'] and newmeta['test_updates']==['tests/orphan_fixture.sh']
for f in (prior/'final-set').iterdir():
 if f.name.endswith(('.ipk','.apk','.pem')):assert sha(f)==sha(prior/'release-b'/f.name)
assert sha(after)==sha(P(os.environ['PRIOR'])/'src/tests/orphan_fixture.sh')
with tempfile.TemporaryDirectory(dir=w/'tmp')as folder:
 td=P(folder);sub=td/'110';sub.mkdir()
 status=sub/'status';lock=td/'test.lock'
 def run(code):return sp.Popen(['ucode','-e',code.replace('"/proc/"','"'+folder+'/"').replace('/var/lock/proxy-guard.lock',str(lock)),'110'],stdout=sp.PIPE,stderr=sp.PIPE)
 def complete(task,success,reason=''):
  out,err=task.communicate(timeout=6)
  assert (task.returncode==0)==success and reason in err.decode(),(success,task.returncode,err[:60])
  if not success:assert err
 with lock.open('a')as fd:
  fcntl.flock(fd,fcntl.LOCK_EX)
  status.write_text('State:\tS (sleeping)\n')
  complete(run(oldcheck[0]),False,'Assertion failed')
  proc=run(wait);time.sleep(.157);assert proc.poll()is None
  tmp=td/'next';tmp.write_text('State:\tT (stopped)\n');tmp.replace(status)
  complete(proc,True)
  for check in oldcheck:complete(run(check),True)
  fcntl.flock(fd,fcntl.LOCK_UN)
  for check in oldcheck:complete(run(check),False,'Assertion failed')
  status.unlink();complete(run(wait),False,'fixture process exited before stopping')
  status.write_text('State:\tS (sleeping)\n')
  t=time.monotonic();complete(run(wait),False,'fixture process did not stop')
  elapsed=time.monotonic()-t;assert 1.95<elapsed<5
p=P(os.environ['PRIOR'])/'artifacts/v12'
def job(group,n):
 t=read(p/'campaigns'/group/'progress.json')[n]
 assert t['args']==['ow24','vm_off_lock015','pws'] and t['state']==('review'if group=='boundary' else 'passed')
 return p/'runs'/t['ref']
initial=job('boundary',9);log=initial/'evidence/test.log';data=log.read_text()
assert "tests/orphan_fixture.sh" in data and 'AssertionError: Assertion failed' in data and 'line 1, byte 99' in data
assert oldcheck[0].index('));let f=')+2 in (98,99)
retests=[]
for k in (0,1):
 d=job('orphanRetest',k);m=read(d/'manifest.json')
 assert m['ok']and m['stopped']and m['powered_off']
 ev=d/'evidence/legacy/logs/off-hang-final015-results.json';assert len(read(ev))==8
 retests.append(dict(run=d.name,results_sha256=sha(ev)))
info=dict(prior_source_sha256=oldmeta['source_digest'],previous_update_source_sha256=newmeta['source_digest'],release_source_sha256=read(dest/'build-validation.json')['source']['source_digest'],changed_test=newmeta['test_updates'][0],prior_fixture_only_edit_binaries_unchanged=10,initial_log_sha256=sha(log),prior_fixture=sha(before),updated_fixture=sha(after),unchanged_repeats=retests,initial_observation='Immediate state assertion failed before stop acknowledgement. The actual intermediate state was not captured.',simulated_status=True,delayed_stop_acknowledged=True,missing_process_rejected=True,old_immediate_check_reproduced=True,lock_checks_retained=2,unlocked_controls_rejected=2,stop_timeout_seconds=round(elapsed,3),tested_media=2)
save('orphan-fixture-controls',info)
print('acknowledged delay and retained both lock checks',elapsed)
