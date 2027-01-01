if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import json,hashlib,re
old=P((_lab_root + '/projects/2.0.0-r8/codecheck'))
ref=json.loads((old/'mac.json').read_text())
m=json.loads(P('from-mac.json').read_text())
mac=m['original']
staged=m['expected']
assert set(ref)<=set(mac) and len(ref)==388 and len(mac)==389
edits={k for k in mac if ref.get(k)!=mac[k]}
assert edits=={'tests/native_browser_layout.js','tests/setup_ui_test.js','tests/ui_test.js','package/root/www/luci-static/resources/proxy_guard_setup.js','package/root/www/luci-static/resources/view/proxy-guard/overview.js','package/root/www/luci-static/resources/view/proxy-guard/raw.js'}
meta={k for k in mac if mac[k]!=staged[k]}
assert meta=={'package/Makefile','package/root/usr/lib/proxy-guard/core.lua'}
def sha(x):return hashlib.sha256(x).hexdigest()
assert mac==json.loads(P('../mac.json').read_text())
packed={str(p.relative_to('frozen')):sha(p.read_bytes()) for p in P('frozen').rglob('*') if p.is_file()}
assert set(packed)==set(mac)
docs={k for k in mac if packed[k]!=staged[k]}
assert len(docs)==17
for k in docs:
 assert k.endswith('.md')
 body=(P('frozen')/k).read_text()
 if P(k).name.startswith(('README','USAGE')):
  orig=body.replace('2.0.0-r9','2.0.0-r8').replace('2.0.0-9','2.0.0-8')
 else:
  assert k.startswith('docs/CHANGELOG')
  orig,n=re.subn(r'\n### r9\n\n- [^\n]+\n\n### r8\n','\n### r8\n',body)
  assert n==1
 assert sha(orig.encode())==mac[k],k
 staged[k]=sha(body.encode())
assert staged==packed==json.loads(P('../checks/staged.json').read_text())
P('mac.json').write_text(json.dumps(m,ensure_ascii=False,indent=1,sort_keys=True))
meta.update(docs)
print('file','r8 baseline','local fix','r9 build',sep='\t')
for key in sorted(edits|meta):print(key,ref.get(key,'-'),mac[key],staged[key],sep='\t')
