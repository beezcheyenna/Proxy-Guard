if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import tarfile,shutil,zipfile,os,json,hashlib,subprocess as sp
p=P('private/xui')
u=P('upstream')
with tarfile.open(u/'x-ui-linux-amd64.tar.gz')as t:
 for k in ['x-ui','bin/xray-linux-amd64','bin/geosite.dat','bin/geoip.dat']:
  m=t.getmember('x-ui/'+k);assert m.isfile()
  with t.extractfile(m) as src,(p/k).open('wb')as dst:shutil.copyfileobj(src,dst)
  (p/k).chmod(0o755 if not k.endswith('.dat') else 0o444)
with zipfile.ZipFile(u/'Xray-linux-64.zip') as z:
 x=z.read('xray');print('same as upstream Xray stable:',x==(p/'bin/xray-linux-amd64').read_bytes())
 if x!=(p/'bin/xray-linux-amd64').read_bytes():(p/'xray-upstream').write_bytes(x);(p/'xray-upstream').chmod(0o755)
shutil.copyfile(u/'hysteria-linux-amd64',p/'hysteria');(p/'hysteria').chmod(0o755)
sp.run(['file',p/'x-ui',p/'bin/xray-linux-amd64',p/'hysteria'])
dst=P('media/service.raw')
with dst.open('xb') as f:f.truncate(350*2**20)
sp.run(['mkfs.ext4','-Fq','-m0','-L','PGSERVICE','-d',p,dst],check=True);dst.chmod(0o400)
