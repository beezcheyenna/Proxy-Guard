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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import gzip,base64,os,sys,hashlib,re,tarfile,io,json,subprocess,concurrent.futures
cache=P(os.environ['cache']);art=P(os.environ['art']);lab=P(os.environ['lab'])
assert lab==P.cwd() and str(cache).startswith((_lab_root + '/cache/proxy-guard/arm'))
def sh(b):return hashlib.sha256(b).hexdigest()
def signed(package,key):
 body=package.read_bytes()
 assert gzip.decompress(P(str(package)+'.gz').read_bytes())==body
 pk=base64.b64decode(key.read_bytes().splitlines()[1])
 sig=base64.b64decode(P(str(package)+'.sig').read_bytes().splitlines()[1])
 assert len(pk)==42 and len(sig)==74 and sig[:10]==pk[:10] and pk[:2]==b'Ed'
 Ed25519PublicKey.from_public_bytes(pk[10:]).verify(sig[10:],body)
 return pk[2:10].hex()
def records(text):
 for section in text.split('\n\n'):
  d={t.partition(':')[0]:t.partition(':')[2].strip() for t in section.splitlines() if t and not t[0].isspace() and ':' in t}
  if 'Package' in d:yield d
def ipk(path):
 with tarfile.open(path) as p:
  with tarfile.open(fileobj=io.BytesIO(p.extractfile('./control.tar.gz').read())) as c:
   row=next(records(c.extractfile('./control').read().decode()))
 assert row['Architecture']=='all'
 row.update(Filename=path.name,SHA256sum=sh(path.read_bytes()),Size=path.stat().st_size,Origin='release')
 return row
def deps(row):
 return [s.strip().split(' ')[0] for s in row.get('Depends','').split(',') if s.strip()]
firmware={r['Package']:r for r in records((art/'preloaded.status').read_text())}
idx=cache/'indices'
feeds={l.split()[1]:l.split()[2] for l in P('conf/feeds').read_text().splitlines() if l.split()[1]!='openwrt_telephony'}
feeds['passwall_packages']='https://master.dl.sourceforge.net/project/openwrt-passwall-build/releases/packages-24.10/aarch64_generic/passwall_packages'
repo={};verified={}
for feed,url in feeds.items():
 opt=feed=='passwall_packages'
 path=cache/'archives'/feed if opt else idx/feed
 key=cache/'keys/0abda65a492b4887' if opt else cache/'keys/d310c6f2833e97f7'
 if key.is_file(): verified[feed]=signed(path,key)
 else:raise RuntimeError('missing official feed key '+str(key))
 for row in records(path.read_text()):
  name=row['Package']
  if opt and name not in ('chinadns-ng','dns2socks','tcping','xray-core','geoview','sing-box','ipt2socks'):continue
  if row.get('Architecture') not in ('aarch64_generic','all'):continue
  assert re.fullmatch(r'[A-Za-z0-9._+~-]+\.ipk',row['Filename']),row['Filename']
  row['Origin']=feed
  repo[name]=row
print('feeds',verified,flush=True)
local=[next((lab.parent/'packages').glob('luci-app-proxy-guard_1.0.2-1_all.ipk')),cache/'archives/luci-app-passwall_26.11.3-r1_all.ipk']
release={ipk(f)['Package']:ipk(f) for f in local}
assert release['luci-app-proxy-guard']['SHA256sum']=='67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710'
assert release['luci-app-passwall']['SHA256sum']=='d733c73bc86c9d4acf210bf3872d690b181f5b7fbbfb1cdaad418a6afc9948b3'
seen=set();order=[];errors=[]
def request(name):
 name={"libncursesw6":"libncurses6","ca-certs":"ca-bundle"}.get(name,name)
 if name in firmware and name!='dnsmasq':return
 if name in seen:return
 seen.add(name)
 if name not in repo:errors.append(name);return
 row=repo[name]
 match=re.search(r'kernel \(=([^\)]+)\)',row.get('Depends',''))
 if match:assert match.group(1)==firmware['kernel']['Version']
 for i in deps(row):request(i)
 order.append(row)
for r in release.values():
 for d in deps(r):request(d)
for name in ('kmod-nft-tproxy kmod-nft-socket kmod-veth kmod-dummy kmod-tun kmod-nft-nat ip-full openssl-util python3 xray-core tcpdump-mini').split():request(name)
print('packages',len(order),'MB',round(sum(int(row['Size']) for row in order)/1e6,2),'missing',errors,flush=True)
assert not errors
def retrieve(row):
 src=feeds[row['Origin']]+'/'+row['Filename']
 dest=cache/'ipk'/row['Filename']
 r=subprocess.run([lab.parent/'bin/fetch',src,str(dest),row['SHA256sum']],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 if r.returncode:
  print('FAILED',row['Package'],src,r.stderr[-240:],flush=True)
  return row['Package']
 assert dest.stat().st_size==int(row['Size'])
 assert sh(dest.read_bytes())==row['SHA256sum']
 print('received',row['Package'],row['Version'],flush=True)
 return ''
def summary(row):return {k:row[k] for k in ('Package','Version','Architecture','Filename','SHA256sum','Size','Origin')}
plan=dict(overrides=verified,feeds=feeds,packages=list(map(summary,order)),release=[summary(v) for v in release.values()])
(art/'packages.lock.json').write_text(json.dumps(plan,indent=2,sort_keys=True)+'\n')
if 'fetch' in sys.argv:
 with concurrent.futures.ThreadPoolExecutor(max_workers=6) as tp:fail=list(filter(bool,tp.map(retrieve,order)))
 print('failures:',fail,flush=True);assert not fail
