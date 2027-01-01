if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,sys
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
for row in json.loads(P('flows/index.json').read_text()):
 s=P(row['kit']);d=P('runs')/row['case'];case=json.loads((d/'case.json').read_text());fw=case['fw']
 for file,expected in {'runner.py':case['runner'],**{n:h for n,h in case['kit'].items() if n.startswith(('guest/','ui/'))}}.items():
  assert sha(s/file)==expected,file
 pkg=next(k for k in case['kit'] if k.endswith(('.apk','.ipk')))
 assert case['kit'][pkg]==sha(P('candidate')/pkg)
 assert case['kit'][pkg] in (d/fw/'verify.txt').read_text()
 assert all(hashlib.sha256(f.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r10)')).hexdigest() in (d/fw/'resources.txt').read_text() for f in P('src/package/root/www/luci-static/resources').rglob('*.js'))
 for guest in ('browser',fw):
  if guest not in case:continue
  m=case[guest];args=m['command']
  assert args[args.index('-nic')+1]=='none' and args[args.index('-netdev')+1].startswith('stream,id=only,') and 'addr.type=unix,addr.path=' in args[args.index('-netdev')+1]
  assert m['exit']==0 and m['stopped']>m['started'] and 'extracted' in m
 assert not (P('staging')/d.name.split('-')[-1]).exists()
 print(row['id'],d.name,row['kit'],'kit, candidate, UI files, isolated NIC, exit and cleanup OK',row['result'],len(row['shots']))
