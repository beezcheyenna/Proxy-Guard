if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import shutil,hashlib,json
from pathlib import Path as P
d=P('candidate')
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
h=sha(d/'SHA256SUMS')
assert h=='3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52'
items={n:s for s,n in (l.split() for l in (d/'SHA256SUMS').read_text().splitlines())}
assert len(items)==12 and all(sha(d/n)==s for n,s in items.items())
P('checks/r8.json').write_text(json.dumps(dict(sha=h,items=items),indent=2))
r=P('scripts/base')
shutil.copytree('../2.0.0-r7/scripts/mobile7',r)
for n in ('runner.py','vmguard.py','guest/init.sh'):
 p=r/n
 s=p.read_text().replace('2.0.0-r7',P.cwd().name).replace("'r7'","'r8'").replace('qa7-','qa8-').replace('fdedf70c53787e75cdbe5f1bede3fed0d1a8404b44a5828557b51ec3bf546521',h).replace('in 7) :','in 8) :')
 s=s.replace("  return machine",'''  installed_files=machine.do("cd /www/luci-static/resources; sha256sum view/proxy-guard/*.js proxy_guard*.js; uci -q get luci.main.mediaurlbase; /etc/init.d/proxy-guard status; ubus call proxy_guard status","resources.txt")
  for js in P(Q/'src/package/root/www/luci-static/resources').rglob('*.js'):assert sha(js) in installed_files
  return machine''')
 p.write_text(s)
