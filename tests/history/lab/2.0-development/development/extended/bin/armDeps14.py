if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import subprocess as sp,json,os,shutil,hashlib
w=P.cwd()
assert w==P(os.environ['W']) and os.environ['tag']=='v14'
d=w/'build/arm-swap-deps14';apk=os.environ['apk']
key=d/'openwrt-25.12.pem'
old=P(os.environ['PRIOR'])/'cache/fetch25/etc/apk'
assert key.read_bytes()==(old/'keys'/key.name).read_bytes()
urls=(old/'repositories').read_text().splitlines()
assert len(urls)==4 and all(url.startswith('https://downloads.openwrt.org/releases/25.12.6/')and url.endswith('/packages.adb') for url in urls)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
root=d/'indexes'
root.mkdir()
summary={}
for ix,url in enumerate(urls):
 folder=root/str(ix);folder.mkdir()
 target=folder/'packages.adb'
 sp.run(['curl','-q','-fsSL','--proto','=https','--retry','2','--max-time','80','-o',str(target),url],check=True)
 z=sp.run([apk,'--no-network','--keys-dir',str(d/'feeds'),'verify',str(target)],capture_output=True,text=True)
 print(ix,target.stat().st_size,z.returncode,(z.stdout+z.stderr).strip()[-58:])
 assert z.returncode==0 and 'OK'in z.stdout+z.stderr
 summary[str(ix)]=dict(url=url,sha256=sha(target),verified=True)
(root/'summary.json').write_text(json.dumps(summary,indent=1))
