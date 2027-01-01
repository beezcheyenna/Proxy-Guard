if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,tempfile,subprocess as sp,json,pathlib,hashlib
p=pathlib.Path; d=p('build/arm-swap-deps14')
def extract(f):
 with tempfile.TemporaryDirectory(dir='tmp') as root:
  sp.run([os.environ['apk'],'--no-network','--allow-untrusted','extract','--no-chown','--destination',root,str(f)],check=True,stdout=sp.PIPE)
  return {str(a.relative_to(root)):[oct(a.lstat().st_mode&511),os.readlink(a)if a.is_symlink()else hashlib.sha256(a.read_bytes()).hexdigest()]for a in p(root).rglob('*')if a.is_file() or a.is_symlink()}
e={}
for k,r in json.loads((d/'match.json').read_bytes())['apk'].items():
 if r['sha256']==r['prior_sha256']:continue
 a,b=[extract(q/r['file'])for q in (p('cache/arm25'),d/'verified')]
 print(k,len(a),a==b)
 assert a and a==b
 e[k]=a
assert len(e)==2
P=pathlib.Path;w=P.cwd();o=P(os.environ['out']);media=w/'build/arm-liveB14'
assert w==P(os.environ['W']) and o==w/'artifacts/v14'
import shutil,sys
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def copy(a,b):
 assert a.is_file()and not a.is_symlink() and not b.exists()
 b.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(a,b)
 assert sha(a)==sha(b)
def prepare(ver,ff):
 arch='aarch64_generic'if ff=='g'else'aarch64_cortex-'+ff
 base=media/(ver+'-'+ff)
 raw=w/'vm/base'/('liveB-arm14-'+ver+'-'+ff+'.raw')
 assert not raw.exists() and not base.exists()
 base.mkdir(parents=True)
 current=o/'gnu17-set'
 assert sha(current/'SHA256SUMS')=='dc5877b6327835c97a0e8e2d4f01a04b28d09edf830439f9d3546622e5c42f13'
 sums={k:v for v,k in [x.split('  ')for x in (current/'SHA256SUMS').read_text().splitlines()]}
 previous=P(os.environ['p'])/'packages'
 ext='apk'if ver=='25'else'ipk'
 new,=current.glob('*'+arch+'.'+ext)
 old=previous/('luci-app-proxy-guard-1.0.2-r1.apk' if ver=='25'else'luci-app-proxy-guard_1.0.2-1_all.ipk')
 assert sha(new)==sums[new.name]
 assert sha(old)==('c5e0ddf40de2034fa6d883f670533300a038cf0350e66913c31b555efaf9d691' if ver=='25'else'67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710')
 copy(new,base/'new'/new.name);copy(old,base/'old'/old.name)
 copy(w/'opt/proto/arm-liveB14.sh',base/'install.sh')
 copy(w/'opt/proto/arm-live14.lua',base/'control.lua')
 worker=P(os.environ['PRIOR'])/'build/arm-endpoint/lab-only'
 assert sha(worker)=='2fe70fefe4650191951457fcec2a09156b7dfe3ea639a00a6df6c4d4f0cfd961'
 copy(worker,base/'lab-only')
 (base/'lab-only').chmod(0o700)
 (base/'ARM-ONLY').touch()
 (base/'pkgarch').write_text(arch+'\n')
 match=json.loads((d/'match.json').read_bytes())
 if ext=='apk':
  for p0,name in [(current,'new'),(previous,'old')]:
   a=p0/'proxy-guard-local.pem'
   assert a.read_text().startswith('-----BEGIN PUBLIC KEY-----') and sha(a)==(sums['proxy-guard-local.pem'] if name=='new' else '7424bdcdc311be01daa6569abeb8e361f087d9c20539adaf10da6ac7eb6ccd72')
   copy(a,base/'keys'/(name+'.pem'))
  indexes=json.loads((d/'indexes/summary.json').read_bytes())
  for ix,record in indexes.items():
   f=d/'indexes'/ix/'packages.adb'
   assert sha(f)==record['sha256'] and record['verified']
   copy(f,base/'feeds'/ix/'packages.adb')
  for pkg in match['apk'].values():
   f=d/'verified'/pkg['file']
   assert sha(f)==pkg['sha256']
   copy(f,base/'feeds'/pkg['repo']/f.name)
  (base/'repositories').write_text(''.join('/mnt/pg/feeds/'+ix+'/packages.adb\n'for ix in sorted(indexes)))
 else:
  for file,record in match['ipk'].items():
   f=(d if file.startswith('curl_') else w/'build'/('arm-24-v14'+ff)/'deps')/file
   assert f.is_file() and sha(f)==record['sha256']
   copy(f,base/'deps'/file)
 checks=''.join(sha(f)+'  ./'+str(f.relative_to(base))+'\n'for f in sorted(base.rglob('*'))if f.is_file())
 (base/'checksums').write_text(checks)
 with raw.open('xb')as f:f.truncate(32*2**20)
 sp.run(['mkfs.ext4','-Fq','-m0','-d',str(base),str(raw)],check=True)
 raw.chmod(0o400)
 print(ver,arch,len(checks.splitlines()),sha(raw)[:12])
 return dict(arch=arch,series=ver,filename=raw.name,sha256=sha(raw),checks=sha(base/'checksums'),old_sha256=sha(old),new_sha256=sha(new))
assert not media.exists()
items={ver+'-'+ff:prepare(ver,ff)for ver in ['24','25'] for ff in ['g','a53','a72','a76']}
(media/'sources.json').write_text(json.dumps(dict(releases=items,dependency_compare=e),indent=1))
