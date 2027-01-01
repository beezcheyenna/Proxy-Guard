if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import pathlib as pl,zlib,hashlib,struct,sys,csv
P=pl.Path
def ziplen(s):return len(zlib.compress(s,9,-15))
def sha(b):return hashlib.sha256(b).hexdigest()
n='proxy_guard_native.so'
w=csv.writer(sys.stdout)
w.writerow('arch variant mode libcurl ssl crypto native strip_delta deflate_delta apk_est installed_files_est native_or_libs_sha256'.split())
for a,f in [('x86','x86'),('armsr','a72')]:
 b=next(P('inputs').glob('*'+f+'*.apk')).read_bytes()
 base=P('base')/a
 total=sum(x.stat().st_size for x in base.rglob('*') if x.is_file())
 old=(base/'usr/lib/lua'/n).read_bytes()
 u=zlib.decompress(b[4:],-15)
 assert b[:4]==b'ADBd' and zlib.compress(u,9,-15)==b[4:] and u.count(old)==1
 i=u.index(old)
 w.writerow([a,'r10','original',0,0,0,len(old),0,0,len(b),total,sha(old)])
 for v in ["full","slim","compact"]:
  d=P(a)/v
  for m in ['shared','control','static','mixed']:
   try:
    libs=[(d/m/x).read_bytes() for x in ['libcurl.so.4','libssl.so.3','libcrypto.so.3']] if m=='shared' else []
    native=old if libs else (d/m/n).read_bytes()
   except FileNotFoundError:continue
   # Evaluate data bytes only. No package, signature or modified APK stream is saved.
   if libs: new=u+b''.join(libs)
   else: new=u[:i]+native+u[i+len(old):]
   dz=ziplen(new)-(len(b)-4)
   du=sum(map(len,libs))+len(native)-len(old)
   w.writerow([a,v,m,*([len(x) for x in libs] or [0,0,0]),len(native),du,dz,len(b)+dz,total+du,' '.join(sha(x) for x in libs or [native])])
