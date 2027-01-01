if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,hashlib,shutil,tarfile,json,subprocess as sp,tempfile
from pathlib import Path as P
proj=P(os.environ['p'])/'clients'
old=P(os.environ['c'])/'clients'
up=P('upstream')
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
lock=json.loads((up/'lock.json').read_text())
for name,rec in lock.items():assert digest(up/name)==rec['sha256'],name
for fmt,release in [('ipk','24.10'),('apk','25.12')]:
 with tempfile.TemporaryDirectory() as td:
  src=P(td);pk=src/'packages';pk.mkdir()
  dst=P('media')/('clients-'+fmt+'.raw')
  versions={'luci-app-passwall':'26.12.26-r1','luci-app-passwall2':'26.12.1-r1','luci-app-openclash':'0.48.002','sing-box':'1.14.11','nikki':'2026.12.12-r1','luci-app-nikki':'1.27.0-r1','mihomo-meta':'1.19.35'}
  table=''
  with tarfile.open(up/f'nikki_x86_64-openwrt-{release}.tar.gz') as tar:
   for row in json.loads((proj/'packages.json').read_text()):
    if row['format']!=fmt:continue
    n=row['name']
    if n in ('nikki','luci-app-nikki','mihomo-meta'):
     file=next(x for x in tar.getmembers() if x.isfile() and P(x.name).name.startswith(n+('_' if fmt=='ipk' else '-')+versions[n]) and x.name.endswith('.'+fmt))
     d=pk/P(file.name).name
     d.write_bytes(tar.extractfile(file).read())
    elif n in versions:
     f=next(up.glob('*'+n+('_' if fmt=='ipk' or n=='sing-box' else '-')+'*.'+fmt))
     assert f.name in lock
     d=pk/(f.name.split('_',1)[1] if n=='luci-app-passwall' else f.name);shutil.copyfile(f,d)
    else:
     d=pk/row['file'];shutil.copyfile(old/fmt/row['file'],d)
     assert digest(d)==row['sha256'],d
    table+='\t'.join([n,d.name,digest(d),versions.get(n,row['version'])])+'\n'
  (src/'packages.tsv').write_text(table)
  (P('records')/(fmt+'-clients.tsv')).write_text(table)
  (src/'format').write_text(fmt+'\n')
  shutil.copyfile(proj/'install.sh',src/'install.sh')
  part=dst.with_suffix('.part')
  with part.open('wb') as f:f.truncate(218*2**20)
  sp.run(['mkfs.ext4','-Fq','-m0','-L','PGCLIENT'+fmt.upper(),'-d',src,part],check=True)
  part.chmod(0o400);part.replace(dst)
  print(digest(dst),dst)
