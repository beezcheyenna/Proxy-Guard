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

folder=P(os.environ['PRIOR'])/'artifacts/v11'
d=folder/'results'
expected='5b596e0fe56b7d3d5c5a98005fd6a35e0c69ff083d47b3455b79888099b527ec'
sums=read(d/'checksums.json')
assert sha(d/'checksums.json')==expected
assert all(sha(d/k)==v for k,v in sums.items())
a=read(d/'summary.json')
assert a['development_tree_sha256']=='e4cc29c83e2e2540665eaf17da309ec95ff6c219db3b87b2f3bfea71fb3dde78'
assert a['raw_cases']['raw_case_runs']==615 and a['raw_cases']['reviewed_initial_runs']==14
previous=list(csv.DictReader((d/'reviews.csv').open(encoding='utf-8-sig')))
assert len(previous)==14
table('previous-round-reviews',previous)
replay=[]
for f in sorted(folder.glob('settings-review/*/evidence/concurrent-result.json')):
 info=read(f);m=read(f.parents[1]/'manifest.json')
 assert m['ok'] and m['fw']=='ow25' and m['stopped'] and m['powered_off'] and m['status']==0
 assert info['returned']==('conflict' if info['stage']=='success' else 'rolled_back')
 assert info['latest_preserved']==info['new_confirmed']==info['after_reconcile']==(info['stage']=='success')
 replay.append(dict(firmware=m['fw'],run=m['id'],stage=info['stage'],decision=info['returned'],latest_preserved=info['latest_preserved'],confirmed_new=info['new_confirmed'],restored_old=info['restored_old'],digest=sha(f)))
assert len(replay)==3 and {r['stage']for r in replay}=={'preflight','rollback','success'}
table('previous-round-setup',replay)
diagnostic=[]
for bucket in ['settings-review','settings-dev12','settings-lock12']:
 for f in sorted(folder.glob(bucket+'/*/manifest.json')):
  m=read(f);e=f.parent/'evidence';log=e/'test.log';s=log.read_text(errors='replace')
  if m['ok']:result='completed'
  elif "module 'proxy-guard.setup' not found" in s:result='fixture module search path'
  elif 'TimeoutExpired' in s and 'busy=observe' in s:result='first held-file test timed out after 35 seconds'
  elif "name 'wait' is not defined" in s:result='fixture missing helper'
  else:raise AssertionError(m['id'])
  diagnostic.append(dict(run=m['id'],firmware=m['fw'],stage=bucket,completed=m['ok'],observation=result,trace_sha256=sha(log),manifest_sha256=sha(f)))
assert len(diagnostic)==14 and sum(r['completed']for r in diagnostic)==9
table('transaction-development',diagnostic)
old=read(d/'interrupted-steady.json')
assert old['prior_successes']==1800 and len(old['denied'])==4
save('previous-round',dict(included_in_release_totals=False,development_tree_sha256=a['development_tree_sha256'],result_index_sha256=expected,initial_runs=615,first_pass=601,reviewed=14,diagnostic_attempts=len(diagnostic),interrupted_case=dict(prior_successes=1800,denied=4,repetitions=2,subsequent_successes=3840,repeat_failures=0,cause='No conclusive root cause recorded'),reproduced_write_conflicts=[r['stage']for r in replay if not r['latest_preserved']],current_package_retests='setup-contention.csv',changed_files='final-changes.csv'))
print('verified history and separate transaction experiments')
