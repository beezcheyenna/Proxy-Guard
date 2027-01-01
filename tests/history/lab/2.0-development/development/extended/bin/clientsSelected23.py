if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
rawsrc=P('bin/caseFinal19.py').read_text().split('records=[];matrix=[];ledger=')[0]
assert rawsrc.endswith('evidence_sha256=sha(f)))\n') and len(rawsrc.splitlines())<70
exec(compile(rawsrc,'bin/caseFinal19.py','exec'))
import itertools
matrix=[]
profiles='hpr hpt nkr nkt ocr oct p2s p2x pws pwsr pwx pwxr'.split()
firmware='im24 im25 is24 is25 ow24 ow25'.split()
expected=set(itertools.product(firmware,profiles,['web','public']))
def resolve(job):
 n,k=job.split('/')
 r=read(o/'campaigns'/n/'progress.json')[int(k)]
 assert r['index']==int(k)
 return r
cases=list(csv.DictReader((dest/'campaign-coverage.csv').open(encoding='utf-8-sig')))
rows=[r for r in cases if r['initial_job'].startswith('compat/')and r['confirmed']=='True']
assert len(set(r['verified_job']for r in rows))==len(rows)
for row in rows:
 first=row['initial_job'];verified=row['verified_job']
 a=resolve(first);r=resolve(verified)
 if verified!=first:assert r['source_job']==first
 args=r['args'];ref=r['ref']
 assert a['args']==args and args[1]in ('client_pair','client_guard')and a.get('env',{})==r.get('env',{})and a.get('driver','case')==r.get('driver','case')=='case'
 assert row['firmware']==args[0]and row['args']==' '.join(args[2:])and row['test']==args[1]
 assert r['state']=='passed'and r['rc']==0
 d=o/'runs'/ref;manifest=d/'manifest.json';m=read(manifest)
 assert machine(m)and m['fw']==args[0]and m['id']==ref and sha(manifest)==row['verified_manifest_sha256']
 assert 'Traceback (most recent call last):' not in (d/'evidence/test.log').read_text(errors='replace')
 n=len(matrix)
 pair(d,args,ref,verified)
 assert len(matrix)-n==(2 if args[1]=='client_pair'else 1)
 for entry in matrix[n:]:
  entry.update(initial_job=first,first_pass=row['first_pass']=='True')
keys={(x['firmware'],x['client'],x['mode'])for x in matrix}
assert len(keys)==len(matrix) and keys<=expected
tests=collections.Counter(x['test']for x in rows)
stats=dict(verified_jobs=len(rows),distinct_firmware_client_modes=len(keys),confirmed_tests=dict(tests),first_pass_jobs=sum(x['first_pass']=='True' for x in rows),initially_passed_modes=sum(x['first_pass']for x in matrix),assertions=sum(x['checks']for x in matrix),missing_count=len(expected-keys))
print(stats)
if os.getenv('INTERIM')!='1':
 assert len(rows)==84 and tests=={'client_pair':60,'client_guard':24}and keys==expected
table('clients-verified',sorted(matrix,key=lambda r:(r['firmware'],r['client'],r['mode'])))
(dest/'clients-verified.json').write_text(json.dumps(stats,indent=1)+'\n')
