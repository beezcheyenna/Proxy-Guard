if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,hashlib,time,subprocess as sp
w=P.cwd();o=w/'artifacts/v14'
assert w==P(os.environ['W']) and o==P(os.environ['out'])
partial=o/'perf-incomplete-start'
assert not partial.exists()
driver=w/'logs/triplet-v14.log'
t=driver.read_text()
assert t.count('Already exists')==2
assert all('vm/'+k+'/base/driver-24.raw' in t for k in ['ref1','v7'])
expected={('v14','ow24'),('v14','ow25'),('ref1','ow25'),('v7','ow24')}
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
runs=[];moves=[]
for m in sorted((o/'perf-data').glob('*/bench/*-repeat2-*/manifest.json')):
 p=m.parents[2].name
 data=json.loads(m.read_bytes())
 fw=data['fw']
 assert (p,fw) in expected and data['stopped'] and data['role']=='repeat2' and data['id']==m.parent.name
 expected.remove((p,fw))
 log=o/'perf-logs'/f'{p}-{fw}-bench-2.log'
 assert data['id']==log.read_text().split()[0]
 dest=partial/p/m.parent.name
 moves+=[(m.parent,dest),(log,partial/p/log.name)]
 records=dict(profile=p,fw=fw,run=data['id'],manifest_sha256=sha(m),log_sha256=sha(log),ok=data.get('ok',False),powered_off=data.get('powered_off',False))
 for file in ['metrics','samples']:
  f=m.parent/('evidence/'+file+'.jsonl')
  if f.is_file():records[file+'_hash']=sha(f)
 runs.append(records)
assert len(runs)==4 and not expected
assert 'qemu-system-' not in sp.check_output(['ps','-e','-o','comm='],text=True)
partial.mkdir()
for src,dest in moves:
 dest.parent.mkdir(exist_ok=True)
 assert not dest.exists() and not src.is_symlink()
 src.rename(dest)
for r in runs:
 assert sha(partial/r['profile']/r['run']/'manifest.json')==r['manifest_sha256']
with (o/'results/benchmark-launch-record.json').open('x') as f:
 json.dump(dict(attempt='bench-2',excluded_all_due_to='two simultaneous symlink initializations before VM launch in reference profiles',missing=['ref1/ow24','v7/ow25'],preserved=runs,log_sha256=sha(driver),new_cohort_required=6,window_thresholds_unchanged=True),f,indent=1)
print('preserved initial cohort',len(runs),[r['ok'] for r in runs])
