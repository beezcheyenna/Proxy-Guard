if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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

import collections
p=o.parent/'v12';d=p/'results'
def last(n):return read(d/(n+'.json'))
def past(n):return list(csv.DictReader((d/(n+'.csv')).open(encoding='utf-8-sig')))
runs=past('cases');index={q['job']:q for q in runs};by={q['run']:q for q in runs if q['run']}
issues=last('rerun-findings')
assert len(index)==len(runs)
assert {q['job']for q in runs if q['passed']!='True'}==set(issues)
interim=os.getenv('INTERIM')
if not interim:
 tasks=[q for f in p.glob('campaigns/*/progress.json')for q in read(f)]
 assert all(q['state']in ('passed','review')for q in tasks)and len(runs)==len(tasks)
 assert len(past('clients'))==144 and all(t['passed']=='True'for t in past('clients'))
notes=[]
for k,v in issues.items():
 r=index[k];links=v['comparisons'].split()
 assert v['type'] and v['finding'] and links and len(set(links))==len(links)
 for other in links:
  sub=index[other]
  assert sub['passed']=='True' and all(sub[t]==r[t]for t in ('firmware','test','parameters')),(k,other)
  if sub['start_utc']<=r['start_utc']:
   assert (k,other) in {('legacyBoot/001','lifecycleB/001'),('legacyClient/001','lifecycleC/001'),('dnsConfirm/001','dnsB/001')}
   assert sub['start_utc']>index[k[:-1]+'0']['start_utc']
  bucket='stability' if sub['test'].startswith('safe-') else 'runs'
  assert sha(p/bucket/sub['run']/'manifest.json')==sub['manifest_sha256']
  if k=='wake2/016':
   assert sub['test']=='safe-error' and sub['firmware']=='ow24'
   d0=p/'stability'/r['run']/'evidence'
   d1=p/'stability'/sub['run']/'evidence'
   assert 'fresh IPv4/IPv6 TCP/UDP actual forwarding expected True: [True, False, True, True]' in (d0/'scenario.log').read_text()
   assert not (d0/'prewire.json').exists() and (d1/'prewire.json').is_file()and(d1/'postwire.json').is_file()
   assert json.loads((d1/'scenario.log').read_text().splitlines()[-1])['event']=='completed'
 notes.append(dict(case=k,firmware=r['firmware'],test=r['test'],parameters=r['parameters'],run=r['run'],checks_before_original_execution=' '.join(t for t in links if index[t]['start_utc']<=r['start_utc']),**v))
old=last('build-validation')
assert old['source']['source_digest']=='b7c1246a2fd757a71906d2a24d3c380c9820027156a8ec03b90d5fb008aaa9a8'
patch=last('permit-test-update')
assert patch['first_install_successful'] and patch['identical_image_success'] and patch['firmwares']==6
assert len(past('permit-lock-controls'))==6 and len(past('arm-permit-confirmation'))==8
assert patch['test_sha256']==sha(w/'src/tests/native_permit.sh')
repeats=last('supplemental-checks')
assert len(repeats['recovery'])==4 and all(t['roles']==4 and t['cycles']==8 and 0<t['respawn']<25 for t in repeats['recovery'])
assert len(repeats['trace_control'])==2 and sum(q['both_complete']for q in repeats['trace_control'])==41256
assert len(repeats['late_repeats'])==3 and sum(q['both_complete']for q in repeats['late_repeats'])==60791
assert all(not t['delays'] and t['deadline']==2.0 for t in repeats['trace_control']+repeats['late_repeats'])
late=repeats['late']
assert late['both_complete']==19496 and late['warmup_complete']==4 and len(late['delays'])==2
assert all(r['wait_ms']>2000 and r['captured_ms']>2000 for r in late['delays'])
assert len(last('lab-assertion-rechecks'))==6 and all(v['verified']for v in last('lab-assertion-rechecks'))
pid=last('identity-transitions')
assert pid['double_read_accepted_disappearing_pid']and pid['joined']['complete'] and not pid['incomplete']['complete']
flags=read(p/'log-flags.json')
examples=[]
for v in flags:
 r=by[v['run']]
 if not v['ok']:
  assert r['job'] in issues
  if v['kind']=='fault':
   assert r['job']=='boundary/009' and v['log']=='evidence/test.log' and v['count']==1
   assert v['samples']==['AssertionError: Assertion failed'] and issues[r['job']]['type']=='fixture synchronization'
   failed=(p/'runs'/v['run']/v['log']).read_text()
   assert "h.cmd((h.root/'tests/orphan_fixture.sh').read_text())" in failed
   assert r'/State:\s+T/' in failed and 'In [-e argument], line 1, byte 99:' in failed
   assert issues[r['job']]['comparisons'].split()==['orphanRetest/000','orphanRetest/001']
  else:assert v['kind']=='script'
  continue
 assert v['kind']=='missing' and v['log']=='evidence/system.log'
 assert r['job'].split('/')[0] in {'policy','policyCycle','policyVerify2','policyMatch','policyBackoff','policyLast'}
 f=p/'runs'/v['run']/v['log']; lines=f.read_text(errors='replace').splitlines()
 hits=[(i,line)for i,line in enumerate(lines)if re.search('proxy[-_ ]guard.*Error: No such file or directory$',line,re.I)]
 assert len(hits)==v['count']
 for i,z in hits:
  prefix=z.rsplit(']: ',1)[0]
  assert lines[i+1].startswith(prefix+']: ')
  call=lines[i+1].split(']: ',1)[1]
  assert re.fullmatch('list (set inet proxy_guard_path (sources|local)[46]|table inet proxy_guard_path)',call),call
  examples.append(dict(job=r['job'],firmware=r['firmware'],run=r['run'],row=i+1,read=call,log_sha256=sha(f)))
assert len(examples)>=10
records=last('watch-observations');assert records['listener_failures']==0
report=dict(source_sha256=old['source']['source_digest'],included_in_release_totals=False,raw_cases=len(runs),raw_passed=sum(q['passed']=='True' for q in runs),reviewed=len(notes),counts=dict(collections.Counter(v['type']for v in notes)),case_index_sha256=sha(d/'cases.csv'),read_errors_in_earlier_builds=len(examples),previous_permit_assertion=patch,identity_controls=pid,repeat_checks=repeats,assertions=last('lab-assertion-rechecks'),listener_observations=records)
print('development',len(runs),len(issues),'reviews;',len(examples),'missing tables from earlier builds')
if not interim:
 table('development-findings',notes)
 table('development-read-errors',examples)
 save('development-round',report)
