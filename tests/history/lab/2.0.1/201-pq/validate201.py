if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,sys,json,subprocess as sp,tarfile,io,os,csv,shutil,collections
from pathlib import Path as P
from glob import glob
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def read(o):return json.loads(o.read_bytes())
def run(*args):return sp.check_output([str(a) for a in args],text=True,timeout=40).strip()
B=P.cwd()
F=P(os.environ['R1'])
Q=F
dest=B/'delivery'
evidence=dest/'验证记录/r2'
build=dest/'构建产物/r2'
evidence.mkdir(parents=True,exist_ok=True);build.mkdir(parents=True,exist_ok=True)
logs=B/'logs'
name='luci-app-proxy-guard'
keyfile='proxy-guard-local.pem'
new=P('candidate')
for d in [new,Q/'candidate']:sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
assert (B/'source.sha256').read_bytes().count(b'\n')==397
sp.run(['sha256sum','-c','--quiet','../source.sha256'],cwd='src',check=True)
assert 'Ran 35 tests' in (logs/'unit.log').read_text() and (logs/'unit.log').read_text().strip().endswith('OK')
assert '0 error(s)' in (logs/'docs.log').read_text()
assert 'ALL_SIGNED_QA' in (logs/'prepare.log').read_text()
assert len(list(new.glob('*.ipk')))==len(list(new.glob('*.apk')))==5
assert not list((B/'tmp').glob('test-keys-*'))
app=['usr/libexec/proxy-guard-core','usr/lib/ucode/proxy_guard_observe.so','usr/lib/lua/proxy_guard_native.so']
ui='www/luci-static/resources/view/proxy-guard/overview.js'
lua='usr/lib/proxy-guard/core.lua'
diffs={app[2],ui,lua,'usr/lib/proxy-guard/worker.lua','usr/lib/proxy-guard/extensions.lua'}
checked=[]
for o in read(B/'validated.json'):
 target=o['build'];platform,arch=target.split('-',1)
 apk=platform=='25'
 v='2.0.1-r2' if apk else '2.0.1-2'
 asset=new/(f'{name}-{v}_{arch}.apk' if apk else f'{name}_{v}_{arch}.ipk')
 sdk=B/('sdk-'+target)
 t=next((sdk/'build_dir').glob('target-*/luci-app-proxy-guard-2.0.1/.pkgdir/luci-app-proxy-guard'))
 path=B/'out'/target
 oldmeta=(Q/'signed'/arch if apk else F/'out'/target)/'files.json'
 meta=(B/'signed'/arch if apk else path)/'files.json'
 old=read(oldmeta)[name];cur=read(meta)[name]
 assert old['arch']==cur['arch']==arch and cur['version']==v
 assert old['depends']==cur['depends'] and old['conffiles']==cur['conffiles']
 assert len(cur['files'])==105 and old['files'].keys()==cur['files'].keys()
 changed={p for p,h in cur['files'].items() if h!=old['files'][p]}
 assert changed==diffs,(target,changed)
 assert '2.0.1 (r2)' in (t/ui).read_text() and '@PROXY_GUARD_VERSION@' not in (t/ui).read_text()
 assert "M.VERSION = '2.0.1'" in (t/lua).read_text() and 'M.PACKAGE_RELEASE = 2\n' in (t/lua).read_text()
 for p in app:
  binary=path/'native'/P(p).name
  assert sha(binary)==cur['files'][p]
  assert b'2.0.1\x00' in binary.read_bytes() and b'2.0.0\x00' not in binary.read_bytes(),binary
 if apk:
  tool=B/'sdk-25-x86_64/staging_dir/host/bin/apk'
  run(tool,'--no-network','--keys-dir',B/'public-test','verify',asset)
  assert run(tool,'adbdump','--format','json',asset)==run(tool,'adbdump','--format','json',path/o['filename'])
 else:assert sha(asset)==o['sha256']
 cpu='x86_64' if arch=='x86_64' else 'aarch64'
 rt=B/('runtime' if apk else 'runtime24')/('x86' if cpu=='x86_64' else 'armsr')
 args=['qemu-'+cpu,next(rt.glob('ld-musl*')),'--library-path',rt,rt/'lua5.1','-e']
 probe=f"package.cpath='{path}/native/?.so';local a=require'proxy_guard_native';local c=dofile('{t/lua}'); assert(a.version==c.VERSION and c.PACKAGE_RELEASE==2 and type(a.https_batch)=='function');print(a.version,c.PACKAGE_RELEASE)"
 assert run(*args,probe)=='2.0.1\t2',target
 checked.append(dict(target=target,filename=asset.name,version=v,size=asset.stat().st_size,sha256=sha(asset),origin=old['version'],payload_count=len(cur['files']),changed=sorted(changed),native=cur['files'][app[2]],ui='2.0.1 (r2)',lua_runtime='2.0.1 (r2)',TLS_traces=o['traces'],test_apk_signature_verified=apk))
 print('OK',target,asset.name,asset.stat().st_size)
assert len(checked)==10 and sum(r['TLS_traces']for r in checked)==178
(evidence/'版本与载荷.json').write_text(json.dumps(checked,indent=2,ensure_ascii=False)+'\n')
for file in new.iterdir():
 if file.is_file():shutil.copyfile(file,build/file.name)
for f in ['logs/docs.log','logs/unit.log','logs/build.log','logs/prepare.log','validated.json']:
 shutil.copyfile(f,evidence/P(f).name)
with (evidence/'包清单.tsv').open('w') as h:
 w=csv.writer(h,delimiter='\t')
 w.writerow(['目标','包名','字节','SHA-256','Lua 模块版本','界面标识','TLS 跟踪数'])
 for r in checked:w.writerow([r[k]for k in ('target','filename','size','sha256','lua_runtime','ui','TLS_traces')])
sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=build,check=True)
print('inventory',sha(build/'SHA256SUMS'))

