if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib
sha='ac2a845f0fdd3738507b26fbe5a77ad7fbc4291e0d4080b803ec65951e78a905'
ipk=next(P("kit").glob("*.ipk"))
assert hashlib.sha256(ipk.read_bytes()).hexdigest()==sha
hs=hashlib.sha256(P("kit/SHA256SUMS").read_bytes()).hexdigest()
P('checks/locked.sha256').write_text(hs+'\n')
P('checks/r10.json').write_text(json.dumps({'items':{ipk.name:sha},'sha':hs}))
for d in ['rig','life','protocol','slowpeer','rate','steady']:
 for f in (P('vm')/d).rglob('*'):
  if not f.is_file() or f.suffix not in ('.py','.sh','.cjs'):continue
  t=f.read_text();s=t.replace('2.0.2-r9','2.0.2-r10').replace('5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b',sha).replace("VER='r9'","VER='r10'").replace("VER == 'r9'","VER == 'r10'").replace('2.0.2-r9','2.0.2-r10').replace('2.0.2-9','2.0.2-10').replace("package_release']==9","package_release']==10").replace('case "$v" in 9)','case "$v" in 10)').replace('qa9web-','qa10web-').replace('qa9life-','qa10life-')
  if s!=t:f.write_text(s)
for n in ['one','one-initial','special']:
 p=P(n);p.write_text(p.read_text().replace('PGVER=r9','PGVER=r10'))
