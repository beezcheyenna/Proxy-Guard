if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib
sha=lambda f:hashlib.sha256(P(f).read_bytes()).hexdigest()
src=P('src')
assert sha('source.sha256')=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
assert json.loads(P('checks/staged.json').read_text())=={str(f.relative_to(src)):sha(f)for f in src.rglob('*')if f.is_file()}=={l[66:]:l[:64]for l in P('source.sha256').read_text().splitlines()}
c=P('candidate')
v=json.loads(P('checks/r2.json').read_text())
assert v['sha']==sha(c/'SHA256SUMS')
assert v['items']=={f.name:sha(f)for f in c.iterdir()if f.name!='SHA256SUMS'}
assert set(v['items'])=={'luci-app-proxy-guard_2.0.1-2_x86_64.ipk','luci-app-proxy-guard-2.0.1-r2_x86_64.apk','proxy-guard-local.pem'}
ui={l[67:]:l[:64] for l in P('checks/build201-ui.sha256').read_text().splitlines()}
assert len(ui)==10
for format,payload in json.loads(P('checks/build201-payload.json').read_text()).items():
 for n,h in ui.items():
  assert payload[n]==h==hashlib.sha256((src/'package/root'/n).read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest()
assert v['items']['proxy-guard-local.pem']=='5b5010b4f3897f377e25a804de6426f5b9b7d2aa1a419be8a32eb5b26eba4aac'
print(v)
tmp=P('checks/locked.tmp')
tmp.write_text(v['sha']+'\n')
tmp.replace('checks/locked.sha256')
