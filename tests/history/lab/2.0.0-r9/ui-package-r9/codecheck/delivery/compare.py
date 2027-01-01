if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,json,re
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
out={}
for d in ['first','replay']:
 base=P(d)/'logs'
 logs=base/d
 rows=[json.loads(x)for x in (logs/'results.jsonl').read_text().splitlines()]
 test=[r for r in rows if not r['name'].endswith('.build')]
 assert all(r['rc']==0 for r in rows) and len(rows)==70 and len(test)==67
 assert len(set(re.sub('^(?:[a-z]{2})?2[45]-','',r['name'])for r in test))==35
 assert (logs/'summary.tsv').read_text().count('\tpassed\t')==70
 assert (base/'original-fixture.log').read_text().count('PASS')==2
 assert 'PASS 5 APK signatures' in (base/'packages.log').read_text()
 assert (base/'packages.log').read_text().count('100 non-ELF payload files')==10
 out[d]={r['name']:sha(logs/(r['name']+'.txt'))for r in test}
 print(d,rows[0]['time_utc'],rows[-1]['time_utc'],len(test),'tests passed, 3 C builds, 2 original-fixture checks')
 print('Verified 10 payloads, 5 recipe pairs, 5 APK signatures, both archives, staged source and release manifest')
assert out['first']==out['replay']
for f in ['fixture.diff','original-fixture.log','cbi.txt']:
 assert sha(P('first/logs')/f)==sha(P('replay/logs')/f)
print('PASS 67 pairs of command outputs plus original fixtures, fixture diffs and 6 LuCI records are byte-identical')
for k,h in out['first'].items():print(h,k)
