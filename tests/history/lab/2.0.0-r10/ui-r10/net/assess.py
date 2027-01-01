"""Account for every failed independent check; preserve the original verdict."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json
from pathlib import Path as P
C=json.loads(P('net/coverage.json').read_text())
R=json.loads(P('net/paths.json').read_text())
assert len(C)==10
fail={k:[a for a,b in c['checks'].items() if not b]for k,c in C.items() if not all(c['checks'].values())}
print('independent failures',fail)
assert 'net-C' in fail
for k,flags in fail.items():
 assert flags==['matching_probes'] and k in R
 assert sorted(C[k]['unmatched'])==sorted(z['probe']['tag']for z in R[k]['unmatched'])
assert set(C['net-C']['unmatched'])=={'QA2-run65-'+s for s in ('4tcp','4udp','6tcp','6udp')}
assert P('net/coverage-final.log').read_text().rstrip().endswith('exit 1')
P('net/independent-failures.json').write_text(json.dumps(fail,indent=1)+'\n')
