if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib, json, os, re, shutil, subprocess as s, tarfile, io
from pathlib import Path as P
c=P(os.environ['c']); w=P.cwd()
deps=['liblua5.1.5','libnghttp2-14','libcurl4','lua','libuci-lua','luci-lib-jsonc','luci-lib-nixio']
apk=w/'builds/25-x86-64/staging_dir/host/bin/apk'
evidence={}
for v in ['24','25']:
 if v=="24":deps.append("zlib")
 else:deps.remove("zlib")
 for target in ['x86','armsr']:
  root=w/f'builds/root-{v}-{target}'
  key=f'{v}-{target}'
  verified=json.load(open(c/('feeds/ow'+v)/'verified.json'))
  if v=='24' and target=='armsr':
   idx={}
   for t in ['base','packages','luci']:
    for part in (c/f'arm/indices/openwrt_{t}').read_text().split('\n\n'):
     data=dict(re.findall(r'^(\S+): (.*)$',part,flags=re.M))
     if data.get('Package') in deps:idx[data['Package']]=dict(filename=data['Filename'],sha256=data['SHA256sum'])
   verified=idx
  for name in deps:
   if key=='25-armsr':
    file=next((w/'cache/arm25').glob(name+'-[0-9]*.apk'))
   else:
    folder=c/('feeds/ow'+v+'/pkg') if target=='x86' else c/'arm/ipk'
    file=folder/verified[name]['filename']
    assert hashlib.sha256(file.read_bytes()).hexdigest()==verified[name]['sha256']
   evidence[key+'/'+file.name]=hashlib.sha256(file.read_bytes()).hexdigest()
   if v=='25':
    s.run([apk,'--allow-untrusted','--no-network','extract','--no-chown','--destination',root,file],check=True)
   else:
    with tarfile.open(file) as ipk:
     with tarfile.open(fileobj=io.BytesIO(ipk.extractfile('./data.tar.gz').read())) as t:t.extractall(root,filter='data')
  for lib in ['lua','curl','json-c','ucode']:
   so=root/('usr/lib/lib'+lib+'.so')
   if not so.exists():
    so.symlink_to(next(so.parent.glob(so.name+'.*')).name)
  print(key,[(i.name,os.readlink(i)) for i in (root/'usr/lib').glob('lib*.so') if i.is_symlink() and i.name in ['liblua.so','libucode.so','libcurl.so']])
(w/'evidence/dependencies.json').write_text(json.dumps(evidence,indent=1))
