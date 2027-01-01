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
import os,sys,json,shutil,tarfile,gzip,io,hashlib,subprocess as sp,re
w=P(os.environ['W']);out=P(os.environ['out'])
assert w==P.cwd() and w in out.parents
tag=out.name
label=sys.argv[1]
assert re.fullmatch('[a-z0-9-]+',label)
d=out/label;d.mkdir()
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(files):return sha(''.join(k+h for k,h in sorted(files.items())).encode())
def source(s):
 files={}
 for f in sorted(s.rglob('*')):
  assert not f.is_symlink()
  if f.is_dir():continue
  name=f.relative_to(s).as_posix()
  assert f.is_file() and f.stat().st_nlink==1 and not name.startswith('.git/')
  assert f.suffix.lower() not in ('.so','.o','.ipk','.apk','.pyc','.key','.pem','.p12','.raw','.qcow2','.vmdk') and f.name!='.DS_Store'
  b=f.read_bytes()
  assert not re.search(br"-----BEGIN (?:[A-Za-z0-9]+ )*PRIVATE KEY-----",b)
  assert not any(x in b for x in [b'Users/',_lab_os.fsencode(_lab_root + '/'),_lab_os.fsencode(_lab_os.environ.get('PG_LAB_HOST', 'lab.invalid'))])
  files[name]=sha(b)
 return files
src=w/'src'
full=source(src)
built=source(w/'build/src-gnu17')
assert full==built and digest(full)=='38fd883466bd15ba4fa7c2bd036ce53db6791a5a222426f4625217b12e41e108'
inc={'README.md','CONTRIBUTING.md','LICENSE','LICENSES','package','docs','tests','tools'}
for k in set(full)|set(built):
 if not k.startswith('tests/'): assert full.get(k)==built.get(k),k
assert {f.name for f in src.iterdir()}==inc|{'.github'}
manifest=json.load((out/'package-check.json').open())
assert len(manifest['packages'])==10
for name,x in manifest['packages'].items():
 orig=next((w/'build/rebuild-v13c/pkg').glob('*/'+name))
 assert sha(orig.read_bytes())==x['sha256'] and sha((w/'build'/('pkg-'+tag)/orig.parent.name/name).read_bytes())==x['sha256']
 shutil.copyfile(orig,d/name)
key=w/'public/proxy-guard-local.pem'
assert sha(key.read_bytes())==manifest['public_sha256']
shutil.copyfile(key,d/key.name)
tarname='proxy-guard-source-2.0.0-r1.tar.gz'
prefix='Proxy-Guard-2.0.0'
release={k:h for k,h in full.items()if k.split('/')[0] in inc}
epoch=1792108800
with (d/tarname).open('xb')as stream,gzip.GzipFile(fileobj=stream,mode='wb',filename='',mtime=epoch,compresslevel=9)as gz,tarfile.open(fileobj=gz,mode='w:',format=tarfile.GNU_FORMAT)as tar:
 for f in [src,*sorted(src.rglob('*'))]:
  key=f.relative_to(src)
  if f!=src and key.parts[0]not in inc:continue
  info=tarfile.TarInfo(prefix+('/'+key.as_posix()if f!=src else ''))
  info.mtime=epoch;info.uid=info.gid=0;info.uname=info.gname='root'
  if f.is_dir():
   info.type=tarfile.DIRTYPE;info.mode=0o755;tar.addfile(info)
  else:
   info.mode=0o755 if f.stat().st_mode&0o111 else 0o644
   b=f.read_bytes();info.size=len(b);tar.addfile(info,io.BytesIO(b))
with tarfile.open(d/tarname)as check:
 back={}
 for f in check:
  if f.isdir():continue
  assert f.isfile()and f.name.startswith(prefix+'/')
  name=f.name[len(prefix)+1:]
  assert name not in back
  back[name]=sha(check.extractfile(f).read())
 assert back==release
assert len(list(d.iterdir()))==12
(d/'SHA256SUMS').write_text(''.join(sha(f.read_bytes())+'  '+f.name+'\n'for f in sorted(d.iterdir())))
for f in d.iterdir(): f.chmod(0o644)
sp.run(['sha256sum','--strict','--check','SHA256SUMS'],check=True,cwd=d)
report=dict(files=full,source_digest=digest(full),snapshot_digest=digest(built),included_files=len(back),archive_tree_digest=digest(back),archive_sha256=sha((d/tarname).read_bytes()),test_updates=[k for k in sorted(set(full)|set(built))if full.get(k)!=built.get(k)],manifest_sha256=sha((d/'SHA256SUMS').read_bytes()))
(out/(label+'.json')).write_text(json.dumps(report,indent=1)+'\n')
del report['files'];print(report)
