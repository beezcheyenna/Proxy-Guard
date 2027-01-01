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
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

prior=P(os.environ['PRIOR'])
old=prior/'logs/udpRace17-unmodified.json'
after=w/'compiler/first-run.json'
group=[]
for version,run,folder,ref in [('previous',old,prior/'net-v17',prior),('updated',after,w/'compiler',w)]:
 r=read(run)
 assert r['source_sha256']==sha(ref/'src/package/src/net-udp.c')==sha(folder/'package/src/net-udp.c')
 assert r['target_sha256']==sha(folder/'package/src/proxy_guard_native.so')
 assert r['test_sha256']==sha(w/'bin/udpRace17.py')==sha(prior/'bin/udpRace17.py')
 assert len(r['cases'])==8
 for ix,k in enumerate(r['cases']):
  assert (k['second'],k['bad_id'],k['first_delay'])==[('normal',False,.65),('delayed-greeting',False,.65),('delayed-port',False,.65),('closed',False,.65),('delayed-greeting',True,.65),('delayed-port',False,0),('delayed-greeting',False,1.12),('normal',False,.03)][ix]
  assert k['ok']==(ix in ([0,7] if version=='previous' else [0,1,2,3,7]))
  assert k['associations']==(1 if ix==7 else 2)
  if k['ok']:assert k['ms']<1000 and not k['timeout'] and k['stage']=='passed'
  if ix in [1,2,3]:
   assert k['sent']==1 and 420<k['times_ms']['retry']<k['times_ms']['a']<990
   if version=='updated':assert 620<=k['ms']<850
  if ix==4 and version=='updated':assert k['stage']=='dns_response' and not k['ok']
  if ix in [5,6]:assert k['timeout'] and 995<=k['ms']<1200
  flat={x:y for x,y in k.items() if x!='times_ms'}
  group.append(dict(candidate=version,case=ix+1,**flat,retry_started_ms=k['times_ms'].get('retry'),first_reply_sent_ms=k['times_ms'].get('a'),evidence_sha256=sha(run),test_sha256=r['test_sha256'],source_sha256=r['source_sha256'],module_sha256=r['target_sha256']))
table('udp-parallel-reply',group)
entries=read(w/'logs/tun-arch.json')
assert len(entries)==8
assert {(x['release'],x['arch'],x['updated']) for x in entries}=={(k,t,b)for k in ('24','25')for t in ('x86_64','aarch64') for b in (True,False)}
for r in entries:
 base=w if r['updated']else prior
 assert r['source_sha256']==sha(base/'src/package/root/usr/lib/proxy-guard/services.uc')
 target='x86'if r['arch']=='x86_64' else 'armsr'
 assert r['ucode_sha256']==sha(w/'builds'/('root-'+r['release']+'-'+target)/'usr/bin/ucode')
 assert r['epochs']==2048 and (r['retained'],r['after_close'],r['scans'])==((1,0,2051) if r['updated'] else (2048,2048,2050))
 r.update(test_sha256=sha(w/'bin/tunArch14.py'),evidence_sha256=sha(w/'logs/tun-arch.json'))
table('tun-owner-lifecycle',entries)
root=w/'build/gnu23-spot-v14'
sample=read(root/'trial.json')
assert sample['standard']=='gnu23' and str(sample['macro'])=='202000L' and not sample['package_changes']
assert sample['return_code']==sample['diagnostics']==sample['warnings']==0
assert len(sample['translation_units'])==11 and sample['objects']==sample['objects_matching_gnu17']
assert sample['log_sha256']==sha(root/'trial.log')
assert all(sha(w/'src/package/src'/f)==h for f,h in sample['input_hashes'].items())
assert len(sample['artifacts'])==3
for a in sample['artifacts']:
 assert a['raw_identical'] and a['stripped_identical'] and a['gnu17_hash']==a['gnu23_hash']==sha(w/'builds/C-25-x86_64/stripped'/a['target'])
save('gnu23-comparison',sample)
assert len(list((w/'build/network-abi-v14').glob('*.log')))==10
for f in (w/'build/network-abi-v14').glob('*.log'):
 assert 'PASS original UDP reply during retry handshake, refusal, invalid responses and deadline' in f.read_text()
print('eight UDP scenarios compared, four interpreter pairs, ten native payloads, separate C23 compile')
