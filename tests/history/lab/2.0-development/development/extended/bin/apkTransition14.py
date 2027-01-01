if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
import tempfile,shutil,subprocess as sp
old=P(os.environ['p'])/'packages';new=o/'gnu17-set'
keyname='proxy-guard-local.pem'
version1=old/'luci-app-proxy-guard-1.0.2-r1.apk'
assert sha(old/keyname)=='7424bdcdc311be01daa6569abeb8e361f087d9c20539adaf10da6ac7eb6ccd72'
assert sha(new/keyname)=='62c7251e6bfb28d670ea9056690a3d1bc08de2178c02556bdf6e23dee5b10494'
assert sha(version1)=='c5e0ddf40de2034fa6d883f670533300a038cf0350e66913c31b555efaf9d691'
assert sha(old/'luci-app-proxy-guard_1.0.2-1_all.ipk')=='67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710'
current=sorted(new.glob('*.apk'))
assert len(current)==5 and {sha(f)for f in current}=={q['sha256'] for q in csvs('builds') if q['format']=='APK'}
rows=[]
with tempfile.TemporaryDirectory(dir=w/'tmp')as tmp:
 for label,keys in [('1.0.2',[old]),('2.0.0',[new]),('both',[old,new]),('neither',[])]:
  store=P(tmp)/label;store.mkdir()
  for i,k in enumerate(keys):
   f=k/keyname
   assert f.read_bytes().startswith(b'-----BEGIN PUBLIC KEY-----')
   shutil.copyfile(f,store/('release-'+str(i)+'.pem'))
  for f in [version1]+current:
   expected=f.parent in keys
   r=sp.run([os.environ['apk'],'--no-network','--keys-dir',str(store),'verify',str(f)],capture_output=True,timeout=10)
   message=(r.stdout+r.stderr).decode(errors='replace')
   assert (r.returncode==0)==expected and (': OK' in message if expected else 'UNTRUSTED' in message.upper()),(label,f.name,r.returncode,message[:158])
   rows.append(dict(file=f.name,sha256=sha(f),public_keys=label,apk_exit=r.returncode,verified=expected))
assert len(rows)==24 and len([v for v in rows if v['verified']])==12
table('apk-verification-matrix',rows)
save('apk-verification',dict(old_public_key_sha256=sha(old/keyname),new_public_key_sha256=sha(new/keyname),isolated_validation=True,local_package_trust_unchanged=True,new_package_accepted_with_old_key_only=False,old_package_accepted_with_new_key_only=False,checks=len(rows),expected_accepts=12,expected_rejections=12))
print('24 signature checks. Both releases require their matching public key.')
