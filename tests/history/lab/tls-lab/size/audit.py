if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,subprocess,hashlib,tarfile
def run(*args):return subprocess.check_output(args,text=True)
def exports(f):
 return sorted(l.split()[-1] for l in run('readelf','--dyn-syms','-W',f).splitlines() if ' GLOBAL ' in l and ' UND ' not in l)
def deps(f):return sorted(re.findall(r'Shared library: \[(.*?)\]',run('readelf','-d',f)))
with tarfile.open(next(P('inputs').glob('*.tar.gz'))) as t:
 n=0
 for m in t:
  if m.isfile():
   f=P('src',*P(m.name).parts[1:])
   assert f.read_bytes()==t.extractfile(m).read(),f
   n+=1
 print('verified unmodified input snapshot',n)
for a in ['x86','armsr']:
 mod='proxy_guard_native.so'
 base=P('base',a,'usr/lib/lua',mod)
 print(a,'r10',deps(base),len(exports(base)))
 for v in ['slim','full','compact']:
  d=P(a,v)
  for m in ['control','mixed','static']:
   f=d/m/mod
   if not f.is_file():continue
   e=exports(f)
   needed=deps(f)
   print(f,len(e),'exports',needed, 'diff',set(e)^set(exports(base)))
   assert e==exports(base)
   if m=='static':
    assert needed==['libc.so','libgcc_s.so.1','libjson-c.so.5','liblua.so.5.1.5']
    assert 'BIND_NOW' in run('readelf','-d',f) and 'GNU_RELRO' in run('readelf','-l',f)
    assert not re.search(r'\b(?:SSL_|EVP_|OSSL_|curl_|CRYPTO_|X509_)',run('readelf','--dyn-syms','-W',f))
  if (d/'shared').exists():
   for f in sorted((d/'shared').glob('*.so.*')):
    r=run('readelf','-d',f)
    print(f,deps(f))
    assert 'RPATH' not in r and 'RUNPATH' not in r
  for trace in sorted(d.glob('*/*.trace')):
   if trace.name.startswith('harness'):continue
   lines=[l for l in trace.read_text().splitlines() if re.search(r'open(?:at)?\(.*\.so(?:\.[0-9.]+)?"',l) and ' = -1' not in l]
   if not lines:continue
   assert all(str(P.cwd()) in l for l in lines),(trace,lines)
   if trace.name.startswith(('static-','probe-static-')):
    assert not any(re.search('lib(ssl|curl|crypto)\\.so',l) for l in lines),trace
   if trace.name.startswith('static-'):assert any(str((d/'static'/mod).resolve()) in l for l in lines)
   if trace.name.startswith('shared-'):assert any(str(base.resolve()) in l for l in lines)
  traces=list(d.glob('*/*.trace'))
  if traces: print(a,v,'trace count',len(traces))
