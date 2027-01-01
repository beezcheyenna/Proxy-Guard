if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os,re,hashlib,subprocess as sp,shutil
w=P.cwd();d=w/'build/arm-swap-deps14';apk=os.environ['apk']
assert w==P(os.environ['W']) and os.environ['tag']=='v14'
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
import zlib,struct
def apkblock(f):
 raw=f.read_bytes()
 assert raw[:4]==b'ADBd',f.name
 b=zlib.decompress(raw[4:],-15)
 assert b.startswith(b'ADB.pckg')
 n=struct.unpack_from('<I',b,8)[0]
 assert 16<n<len(b)
 return hashlib.sha256(b[12:8+n]).hexdigest()
def one(f):
 x,=list(f);return x
key=d/'openwrt-25.12.pem'
assert key.read_bytes()==sp.check_output(['debugfs','-R','cat /etc/apk/keys/openwrt-25.12.pem',str(w/'vm/base/arm25.raw')],stderr=sp.DEVNULL)
parts={};indexes={};metadata={};info=json.loads((d/'indexes/summary.json').read_bytes())
assert len(info)==4
repos=[]
for ix,label in sorted(info.items()):
 index=d/'indexes'/ix/'packages.adb'
 assert sha(index)==label['sha256'] and label['verified']
 z=sp.check_output([apk,'--no-network','--keys-dir',str(d/'feeds'),'verify',str(index)],text=True)
 assert ': OK' in z
 repos.append(index)
 dump=sp.check_output([apk,'--no-network','--keys-dir',str(d/'feeds'),'adbdump',str(index)],text=True)
 for block in dump.split('\n  - name: ')[1:]:
  n=block.split('\n')[0]
  vv=re.search('(?m)^    version: (.+)$',block)[1]
  k=n+'-'+vv+'.apk'
  parts.setdefault(k,[]).append((ix,n,int(re.search('(?m)^    file-size: ([0-9]+)$',block)[1]),re.search('(?m)^    hashes: ([0-9a-f]{64})$',block)[1]))
pool=list((w/'build/arm-25-v14g/deps').glob('*.apk'))+[d/'curl-8.23.0-r1.apk']
assert len(pool)==8 and len({q.name for q in pool})==len(pool)
for f in pool:
 ix,n,size,identity=one(parts[f.name])
 location=d/'indexes'/ix/f.name
 if not location.exists():
  if apkblock(f)==identity and f.stat().st_size==size:shutil.copyfile(f,location)
  else:
   url=info[ix]['url'].rsplit('/',1)[0]+'/'+f.name
   assert url.startswith('https://downloads.openwrt.org/releases/25.12.6/packages/aarch64_generic/') and url.endswith('.apk')
   print('additional signed-feed comparison needed for',n)
   sp.run(['curl','-q','-fsSL','--proto','=https','--retry','2','--max-time','85','-o',str(location),url],check=True)
 assert apkblock(location)==identity and location.stat().st_size==size,(n,location.stat().st_size,size,apkblock(location),identity)
 metadata[n]=dict(file=f.name,repo=ix,sha256=sha(location),prior_sha256=sha(f),size=size,adb=identity)
repo_file=d/'repo-list';repo_file.write_text(''.join(str(x)+'\n'for x in repos))
target=d/'verified'
target.mkdir(exist_ok=True)
if not list(target.iterdir()):
 sp.run([apk,'--no-network','--keys-dir',str(d/'feeds'),'--arch','aarch64_generic','--no-cache','--repositories-file',str(repo_file),'fetch','--output',str(target),*sorted(metadata)],check=True)
assert {f.name:sha(f)for f in target.iterdir()}=={r['file']:r['sha256']for r in metadata.values()}
print('ARM25 offline signed repo matches',len(metadata))
c=P(os.environ['c'])
legacy={}
for f in [*(w/'build/arm-24-v14g/deps').glob('*.ipk'),d/'curl_8.23.0-r1_aarch64_generic.ipk']:
 match=[]
 for feed in ('openwrt_base','openwrt_luci','openwrt_packages'):
  index=(c/'arm/indices'/feed).read_text()
  match.extend((feed,i)for i in index.split('\n\n')if '\nFilename: '+f.name+'\n' in i)
 feed,raw=one(match)
 data=dict(re.findall('(?m)^(\\S+): (.*)$',raw))
 assert data['SHA256sum']==sha(f)and int(data['Size'])==f.stat().st_size
 legacy[f.name]=dict(package=data['Package'],sha256=sha(f),source=feed)
assert len(legacy)==9
print('ARM24 index checks',len(legacy))
(d/'match.json').write_text(json.dumps({'apk':metadata,'ipk':legacy},indent=1))
