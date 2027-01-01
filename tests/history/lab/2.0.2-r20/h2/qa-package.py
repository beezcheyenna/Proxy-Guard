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
import hashlib,sys,io,json,os,re,subprocess,tarfile,tempfile,zlib
sys.path.insert(0,'src/tools')
import build_ipk as ipk,build_apk as apk
def run(*args):return subprocess.check_output(args,text=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def exports(f):
 return sorted(line.split()[-1] for line in run('readelf','--dyn-syms','-W',f).splitlines() if ' GLOBAL ' in line and ' UND ' not in line)
name=sys.argv[1]
ver,arch=name.split('-',1)
a='x86' if arch=='x86_64' else 'armsr'
T=P('sdk-'+name).resolve()
stage=next((T/'build_dir').glob('target-*/luci-app-proxy-guard-2.0.2'))
payload=stage/'.pkgdir/luci-app-proxy-guard'
tool=next((T/'staging_dir').glob('toolchain-*/bin/*musl-strip'))
dest=P('out',name).resolve()
native=dest/'native'
native.mkdir(exist_ok=True,parents=True)
for key in ipk.BINARIES:
 target=native/P(key).name
 assert (payload/key).read_bytes()==(stage/target.name).read_bytes()
 subprocess.run([tool,'--strip-unneeded','-o',target,payload/key],check=True)
 assert _lab_os.fsencode(_lab_root + '/') not in target.read_bytes(),str(target)
module='proxy_guard_native.so'
f=native/module
reference=P('base',a,'usr/lib/lua',module)
assert exports(f)==exports(reference),(exports(f),exports(reference))
dyn=run('readelf','-d',f)
programs=run('readelf','-Wl',f)
symbols=run('readelf','--dyn-syms','-W',f)
needed=sorted(re.findall(r'Shared library: \[(.*?)\]',dyn))
print(name,len(exports(f)),'exports',needed,len(f.read_bytes()),flush=True)
assert set(needed)=={'libc.so','libgcc_s.so.1','libjson-c.so.5','liblua.so.5.1.5'}
assert 'BIND_NOW' in dyn and 'GNU_RELRO' in programs and (ver=='24' or 'RELR' in dyn)
assert 'RPATH' not in dyn and 'RUNPATH' not in dyn
assert re.search(r'GNU_STACK\s+.*\sRW\s',programs)
assert not re.search(r'\b(?:nghttp2_|SSL_|EVP_|OSSL_|curl_|CRYPTO_|X509_)',symbols)
assert '__stack_chk_fail' in symbols
(dest/'elf.txt').write_text(dyn+programs+symbols)
args=type('Options',(),dict(arch=arch,native=native))()
pkg,_,relative,depends,conffiles,desc=ipk.SPECS[0]
files=ipk.package_files(relative,args)
manifest={k[2:]:sha(b) for k,b,m in files}
assert set(depends.split(', ')).isdisjoint({'libcurl4','libopenssl3','libcurl'}) and 'ca-bundle' in depends
assert {str(p.relative_to(payload)) for p in payload.rglob('*') if p.is_file()}==set(manifest)
for k,b,m in files:
 assert ((payload/k[2:]).stat().st_mode & 0o777)==m, k
 if k[2:] not in ipk.BINARIES: assert (payload/k[2:]).read_bytes()==b, k
if ver=='24':
 subprocess.run(['python3','-B','src/tools/build_ipk.py','--output',dest,'--arch',arch,'--native',native],check=True)
 subprocess.run(['python3','-B','src/tools/test_sdk_staging.py','--packages',dest,'--arch',arch,'--native',native],check=True)
 file=next(dest.glob('*.ipk'))
 with tarfile.open(file) as t:
  data=next(t.extractfile(m).read() for m in t if m.name.endswith('data.tar.gz'))
 with tarfile.open(fileobj=io.BytesIO(data)) as t:
  content={m.name.removeprefix('./'):t.extractfile(m).read() for m in t if m.isfile()}
 assert manifest=={k:sha(v) for k,v in content.items()}
 mod=content['usr/lib/lua/'+module]
else:
 ipk.verify_translations()
 tool=T/'staging_dir/host/bin/apk'
 version=ipk.PACKAGE_VERSION+'-r'+ipk.PACKAGE_RELEASE
 file=dest/(pkg+'-'+version+'_'+arch+'.unsigned.apk')
 meta=dict(name=pkg,version=version,arch=arch,description=desc,license=ipk.PACKAGE_LICENSE,origin=pkg,maintainer='Proxy Guard contributors',depends=depends.replace(',',''))
 with tempfile.TemporaryDirectory(dir=dest) as tmp:
  temp=P(tmp)
  tree=temp/'payload'
  for k,b,m in files:
   path=tree/k;path.parent.mkdir(parents=True,exist_ok=True)
   path.write_bytes(b); path.chmod(m)
  base=tree/'lib/apk/packages'
  base.mkdir(parents=True)
  (base/(pkg+'.list')).write_text(''.join('/'+k+'\n' for k in sorted(manifest)))
  (base/(pkg+'.conffiles')).write_text(''.join(k+'\n' for k in conffiles))
  (base/(pkg+'.conffiles_static')).write_text(''.join(k+' '+manifest[k[1:]]+'\n' for k in conffiles))
  for p in [tree,*tree.rglob('*')]:
   if p.is_dir():p.chmod(0o755)
   elif p.parent==base:p.chmod(0o644)
   os.utime(p,(ipk.EPOCH,ipk.EPOCH))
  cmd=[tool,'mkpkg']
  for field,value in meta.items():cmd.extend(['--info',field+':'+value])
  for action,body in apk.scripts(pkg).items():
   (temp/action).write_text(body)
   cmd.extend(['--script',action+':'+str(temp/action)])
  cmd.extend(['--files',tree,'--output',file])
  subprocess.run([tool.with_name('fakeroot'),'--',*cmd],env=dict(os.environ,STAGING_DIR_HOST=str(tool.parent.parent)),check=True)
 info=json.loads(run(tool,'adbdump','--format','json',file))
 assert set(info['info']['depends'])==set(depends.split(', '))
 for k in ('version','license','arch','name'):assert info['info'][k]==meta[k]
 actual={}
 for d in info['paths']:
  for obj in d.get('files',[]):
   path='/'.join(x for x in [d.get('name',''),obj['name']] if x)
   if path.startswith('lib/apk/packages/'):continue
   assert obj['acl']['user']==obj['acl']['group']=='root'
   actual[path]=(obj['hash'],obj['acl']['mode'])
 assert actual=={k[2:]:(sha(b),m) for k,b,m in files}
 raw=file.read_bytes()
 assert raw[:4]==b'ADBd'
 data=zlib.decompress(raw[4:],-15)
 assert data.count(f.read_bytes())==1
 start=data.index(f.read_bytes())
 mod=data[start:start+f.stat().st_size]
assert mod==f.read_bytes()
check=P(a,name,'static')
check.mkdir(parents=True,exist_ok=True)
(check/module).write_bytes(mod)
record={'build':name,'filename':file.name,'bytes':file.stat().st_size,'sha256':sha(file.read_bytes()),'module_bytes':len(mod),'module_sha256':sha(mod),'exports':len(exports(f)),'needed':needed,'depends':depends,'files':len(files)}
(dest/'result.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps(record))

