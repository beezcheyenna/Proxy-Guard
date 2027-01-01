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

import os,hashlib,subprocess as sp,json,re,sys,io,tarfile,tempfile
from pathlib import Path as P
w=P(os.environ['W'])
assert P.cwd()==w and w.exists()
tag=os.environ['tag']
dest=P(os.environ['out'])/'package-check.json'
apk=P(os.environ['apk'])
def digest(data):return hashlib.sha256(data).hexdigest()
def command(*a):return sp.check_output(a,stderr=sp.STDOUT).decode()
def contains_secret(x):
 return any(v in x for v in [b'Users/',_lab_os.fsencode(_lab_root + '/'),_lab_os.fsencode(_lab_os.environ.get('PG_LAB_HOST', 'lab.invalid')),b'BEGIN PRIVATE KEY',b'BEGIN RSA PRIVATE KEY',b'BEGIN OPENSSH PRIVATE KEY',b'.DS_Store',b'@PROXY_GUARD_VERSION@'])
def clean(files):
 for k in files:
  assert k and not k.startswith('/') and not '..' in k.split('/') and not k.endswith(('.pyc','.key','.pem')) and '.git/' not in k and not contains_secret(k.encode()),k
app='luci-app-proxy-guard'
public=w/'public/proxy-guard-local.pem'
assert public.read_bytes().startswith(b'-----BEGIN PUBLIC KEY-----')
e={'public_sha256':digest(public.read_bytes()),'packages':{}}
for ver in ('24','25'):
 for arch in ('x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76'):
  key=ver+'-'+arch
  files=w/'pkg'/key
  note=json.loads((files/'files.json').read_text())[app]
  root=w/'build'/('loaded-'+key+'-'+tag)
  name=app+('_2.0.0-2_'+arch+'.ipk' if ver=='24' else '-2.0.0-r2_'+arch+'.apk')
  bundle=files/name
  b=bundle.read_bytes()
  row=e['packages'][name]={'sha256':digest(b),'bytes':len(b),'arch':arch,'files':len(note['files']),'binaries':{}}
  assert len(note['files'])==103
  clean(note['files'])
  for k,h in note['files'].items():
   item=(root/k)
   assert not item.is_symlink() and item.is_file()
   x=item.read_bytes()
   assert digest(x)==h and not contains_secret(x),(k,h)
   if x[:4]!=b'\x7fELF':continue
   assert item.name in ('proxy-guard-core','proxy_guard_native.so','proxy_guard_observe.so')
   assert x==(w/'builds'/('C-'+key)/'stripped'/item.name).read_bytes()
   h=command('readelf','-hW',item)
   p=command('readelf','-lW',item)
   dyn=command('readelf','-dW',item)
   assert 'ELF64' in h and 'DYN ' in h and ('Advanced Micro Devices X86-64' if arch=='x86_64' else 'AArch64')in h
   assert 'RUNPATH' not in dyn and 'RPATH' not in dyn and 'NOW' in dyn and 'GNU_RELRO' in p
   assert not re.search(r'LOAD\s+[^\n]*RWE',p) and re.search(r'GNU_STACK [^\n]* RW ',p)
   if item.name=='proxy-guard-core':
    assert ('/lib/ld-musl-'+('x86_64' if arch=='x86_64' else 'aarch64')+'.so.1')in p
   libs=re.findall(r'Shared library: \[(.*?)\]',dyn)
   assert 'libc.so' in libs and 'libc.so.6' not in libs and 'libstdc++.so.6' not in libs
   row['binaries'][k]=dict(sha256=digest(x),needed=libs,bits=64,relro=True,nx_stack=True,bind_now=True)
  assert len(row['binaries'])==3
  if ver=='25':
   args=(str(apk),'--keys-dir',str(public.parent),'--no-network','verify')
   row['verified']='OK' in command(*args,bundle)
   assert row['verified']
   with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR'])as tmp:
    test=P(tmp)/name
    x=bytearray(b);x[-53]^=1;test.write_bytes(x)
    r=sp.run([*args,test],capture_output=True)
    assert r.returncode!=0,'corruption not rejected'
    row['corruption_rejected']=True
    test.write_bytes(b)
    (P(tmp)/'empty').mkdir()
    r=sp.run([apk,'--keys-dir',str(P(tmp)/'empty'),'--no-network','verify',test],capture_output=True)
    assert r.returncode!=0
    row['missing_key_rejected']=True
  print('PASS',name,flush=True)
assert len(e['packages'])==10
dest.write_text(json.dumps(e,indent=1)+'\n')
