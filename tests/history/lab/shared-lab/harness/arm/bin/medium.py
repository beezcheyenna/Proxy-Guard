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
import hashlib,tarfile,io,os,json,shutil,sys
cache=P(os.environ['cache']);art=P(os.environ['art']);lab=P(os.environ['lab']);vms=P(os.environ['vms'])
assert P.cwd()==lab and str(lab)==(_lab_root + '/projects/proxy-guard-lab/arm')
name,flavor=sys.argv[1:]
assert name.isalnum() or name.replace('-','').isalnum()
path=vms/name/'media'
path.mkdir()
for d in ('deps','tools'): (path/d).mkdir()
shas=[];installed=[];expected=[];srcs={}
def sha(data):return hashlib.sha256(data).hexdigest()
def add(src,tar,stamp):
 assert sha(src.read_bytes())==stamp
 dst=path/tar/src.name;shutil.copy2(src,dst)
 shas.append(stamp+'  '+str(dst.relative_to(path))+'\n')
 with tarfile.open(src) as outer:
  with tarfile.open(fileobj=io.BytesIO(outer.extractfile('./control.tar.gz').read())) as cc:
   row={t.partition(':')[0]:t.partition(':')[2].strip() for t in cc.extractfile('./control').read().decode().splitlines() if t and not t[0].isspace() and ':' in t}
   assert row['Architecture'] in ('all','aarch64_generic')
   expected.append(row['Package']+' - '+row['Version']+'\n')
   srcs[row['Package']]={'version':row['Version'],'file':src.name,'sha256':stamp}
  if tar=='tools':
   with tarfile.open(fileobj=io.BytesIO(outer.extractfile('./data.tar.gz').read())) as dat:
    for f in dat.getmembers():
     if not f.isfile() or f.name.startswith('./etc/config/'):continue
     assert f.name.startswith('./') and '..' not in f.name.split('/')
     if row['Package']=='luci-app-passwall' and f.name not in ('./etc/init.d/passwall','./usr/share/passwall/app.sh','./usr/share/passwall/nftables.sh'):continue
     installed.append(sha(dat.extractfile(f).read())+'  '+f.name[1:]+'\n')
plan=json.loads((art/'packages.lock.json').read_text())
assert plan['overrides']['passwall_packages']=='0abda65a492b4887'
for row in plan['packages']: add(cache/'ipk'/row['Filename'],'deps',row['SHA256sum'])
pw={'modern':('26.11.3-r1','d733c73bc86c9d4acf210bf3872d690b181f5b7fbbfb1cdaad418a6afc9948b3'),'legacy':('25.12.19-r1','ca0999f37d3a13e951a0d645b1e1ed59382cf7e1cf0e81e951e18c6b0cf7e125')}['legacy' if flavor=='legacy101' else flavor]
add(cache/'archives'/('luci-app-passwall_'+pw[0]+'_all.ipk'),'tools',pw[1])
if flavor=='legacy101':add(lab.parent/'packages/old101/luci-app-proxy-guard_1.0.1-1_all.ipk','tools','a609db1bdbb438849330ed9a3f8d851700ec2b984c2e9b66008ecc017ecbd829')
else:add(lab.parent/'packages/luci-app-proxy-guard_1.0.2-1_all.ipk','tools','67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710')
(path/'expected').write_text(''.join(expected))
(path/'SHA256SUMS').write_text(''.join(shas))
(path/'installed.sha256').write_text(''.join(installed))
(path/'pg-arm-install').write_text('lab only\n')
shutil.copy(lab/'guest/install.sh',path/'install.sh')
(path.parent/'manifest.json').write_text(json.dumps(srcs,sort_keys=True,indent=2)+'\n')
print(len(expected),'packages',len(installed),'files')
