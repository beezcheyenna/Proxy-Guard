if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,json
base=P('scripts/notices')
u=base/'ui'
file='luci-static/resources/view/proxy-guard/overview.js'
raw=P('fix/package/root/www')/file
data=raw.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')
sha=hashlib.sha256(data).hexdigest()
(base/'guest/patched-overview.js').write_bytes(data)
exp=json.loads((u/'expected.json').read_bytes());basehash=exp[file];exp[file]=sha;(u/'expected.json').write_text(json.dumps(exp))
(u/'layout.js').write_text("module.exports="+P("fix/tests/native_browser_layout.js").read_text())
f=u/'check.cjs';s=f.read_text().replace('async function more(){',P('notice-case.js').read_text()+"\nasync function more(){\n if(scene==='ui-notices')return noticeChecks()")
assert 'return noticeChecks' in s;f.write_text(s)
f=base/'runner.py';s=f.read_text().replace('  return machine\n def run(self):',"""  assert self.scene=='ui-notices' and self.client=='none'
  loc='/www/"""+file+"""'
  applied=machine.do('set -e; sha256sum '+loc+'; cp /mnt/qa/guest/patched-overview.js '+loc+'; chmod 644 '+loc+'; sha256sum '+loc,'overlay.txt')
  assert applied.splitlines()==['"""+basehash+"""  '+loc,'"""+sha+"""  '+loc],applied
  self.info['overlay']={'file':loc,'sha256':'"""+sha+"""'}
  self.info['profile']='r2-isolated-UI-copy'
  self.record()
  return machine
 def run(self):""")
assert 'r2-isolated' in s;compile(s,'','exec');f.write_text(s)
print(basehash,sha)
