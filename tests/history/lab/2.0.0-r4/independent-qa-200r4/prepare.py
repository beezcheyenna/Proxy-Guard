if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,os,shutil
q=P.cwd()
old=P(os.environ['OLD'])
sums=q/'candidate/SHA256SUMS'
assert hashlib.sha256(sums.read_bytes()).hexdigest()=='73331761b3610ad83e6044ba17fc8fa7084701ecce1b0302a058cda241f475ac'
items={s.split()[1]:s.split()[0]for s in sums.read_text().splitlines()}
assert len(items)==12
for n,h in items.items():assert hashlib.sha256((sums.parent/n).read_bytes()).hexdigest()==h
(q/'inventory/target.json').write_text(json.dumps({'approved':items},indent=1))
for d in ['guest','ui']:shutil.copytree(old/d,q/d)
for n in ['runner.py','armrunner.py','dispatch.py','duet.py','ui_run.py','assess.py','audit.py','catalog.py','certify.py','network_report.py','passwall_analysis.py','passwall_report.py','verify_isolation.py']:
 s=(old/n).read_text().replace('2.0.0-r3','2.0.0-r4').replace("LEG/'opt/cand37/artifacts/v14/gnu17-set'","Q/'candidate'").replace("LAB/'records/release37.json'","Q/'inventory/target.json'").replace('2.0.0-3','2.0.0-4').replace('2.0.0-r3','2.0.0-r4').replace('qa2-','qa4-')
 if n=='runner.py':
  i=s.index('  reference=');j=s.index('  self.info[\'profile',i)
  s=s[:i]+"""  assert not {'release','repaired'}.intersection(self.args)
  package=next(CAND.glob('luci-app-proxy-guard*x86_64.'+typ))
"""+s[j:].replace("reference or '2.0.0-4'","'2.0.0-4'")
  i=s.index('  if reference:');j=s.index('  assert target',i)
  s=s[:i]+"""  target=expected[package.name]
  assert sha(CAND/'SHA256SUMS')=='73331761b3610ad83e6044ba17fc8fa7084701ecce1b0302a058cda241f475ac'
  assert self.info['kit']['proxy-guard-local.pem']==expected['proxy-guard-local.pem']
"""+s[j:]
 if n=='dispatch.py':s=s.replace("for n in ['guest','ui']:shutil.copytree(n,code/n)","""for n in ['guest','ui']:shutil.copytree(n,code/n)
if os.getenv('EXT'):
 ex=root/'extras'/os.environ['EXT']
 for path in ex.rglob('*'):
  rel=path.relative_to(ex)
  if path.is_file() and (rel.parts[0]in ('guest','ui') or rel.name in ('ui_run.py','duet.py')):shutil.copy2(path,code/rel)
 assert (code/'guest/init.sh').read_bytes()==(root/'guest/init.sh').read_bytes()""")
 (q/n).write_text(s)
p=q/'guest/init.sh';p.write_text(p.read_text().replace('2.0.0-r3','2.0.0-r4').replace(r'2\.0\.0-r?3|1\.0\.2-1',r'2\.0\.0-r?4'))
rs=[r for r in json.loads((old/'report/runs.json').read_text()) if r['profile']=='2.0.0-3'and r['outcome']=='executed']
assert len(rs)==180
cases={x['group']+'/'+x['index']:dict(task=[x['fw'],x['client'],x['scene'],*x['args']],prior=x['run'],duration=x['duration']) for x in rs}
(q/'inventory/original.json').write_text(json.dumps(cases,indent=1))
