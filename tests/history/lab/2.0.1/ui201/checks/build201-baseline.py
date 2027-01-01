#!/usr/bin/env python3
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,json,os,sys
from pathlib import Path as P
Q=P(__file__).resolve().parents[1]
B=Q/'build201'
C=Q/'checks'
expected='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
pkg='luci-app-proxy-guard'
native=['usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so']
sha=lambda d:hashlib.sha256(d).hexdigest()
def verify():
 def manifest(d):
  assert not any(p.is_symlink() for p in d.rglob('*'))
  return {str(p.relative_to(d)):sha(p.read_bytes())for p in sorted(d.rglob('*'),key=str)if p.is_file()}
 m=manifest(Q/'src')
 assert len(m)==397 and manifest(B/'src')==m
 digest=''.join(f'{h}  {k}\n'for k,h in m.items()).encode()
 assert sha(digest)==expected and digest==(Q/'source.sha256').read_bytes()
 return m
root=B/'src/package/root'
def content():
 raw={str(f.relative_to(root)):f.read_bytes()for f in root.rglob('*')if f.is_file()}
 ov='www/luci-static/resources/view/proxy-guard/overview.js'
 tag=b'@PROXY_GUARD_VERSION@'
 assert raw[ov].count(tag)==1 and sum(d.count(tag) for d in raw.values())==1
 raw[ov]=raw[ov].replace(tag,b'2.0.1 (r2)')
 return raw
def ui(files):
 result={p:sha(d) for p,d in sorted(files.items()) if p.endswith(('.js','.lmo','/fast-watch.uc'))}
 assert [sum(k.endswith(e) for k in result)for e in ('.js','.lmo','/fast-watch.uc')]==[4,5,1]
 return result
if __name__=='__main__':
 m=verify()
 items=ui(content())
 (C/'staged.json').write_text(json.dumps(m,indent=2,ensure_ascii=False)+'\n')
 (C/'build201-ui.sha256').write_text(''.join(f'{h}  /{p}\n'for p,h in items.items()))
 print(len(m),expected,len(content()),len(items))
