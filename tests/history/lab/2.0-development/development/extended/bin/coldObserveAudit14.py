if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')
early,=(o/'arm-fresh').glob('*/manifest.json')
assert sha(early)=='1c6085c95ad4f4db72e03cfe15136b2610d17b0993333726441bb9273d22159a'
pre=read(early)
assert not pre['ok'] and pre['powered_off'] and pre['stopped'] and pre['status']==0
assert not (early.parent/'install.log').exists() and 'newlines in serial commands' in (w/'logs/armfresh-1-25-a76-v14.log').read_text()
duplicate,=(o/'arm-fresh-b').glob('*/manifest.json')
assert sha(duplicate)=='7a53fbbbe761b57fee5af53194768ed7befa41568500dc15b4f6777529429c66'
dup=read(duplicate)
assert not dup['ok'] and dup['stopped'] and dup['powered_off'] and dup['status']==0
assert dup['probe_sha256']==sha(w/'opt/proto/coldObserve14.lua')
body=log(duplicate.parent,'install')
mi,=[json.loads(s[9:])for s in body.splitlines()if s.startswith('OBSERVED ')]
assert 'PASS ARM native timed permit aarch64_cortex-a76' in body and mi['polls']==1
assert [mi['first'],mi['ready']].count(None)==1 and (mi['first'] or mi['ready'])['full']
assert 'TypeError' in (w/'logs/armfreshb-1-25-a76-v14.log').read_text()
d0=o/'arm-fresh-c'
pkgs={'24':('.ipk','24.10.8'),'25':('.apk','25.12.6')}
counts=collections.Counter()
all_rows=[]
bases={v:sha(w/'vm/base'/('arm'+v+'.raw'))for v in pkgs}
for path in sorted(d0.glob('arm*-observedv14*/manifest.json')):
 d=path.parent
 m=read(path)
 if os.environ.get('INTERIM') and not m.get('stopped'):continue
 assert m['id']==d.name and m['stopped'] and m['powered_off'] and m['status']==0 and m['ok'] and m['accel']=='tcg'
 v=m['fw'][-2:]
 k=m['role'].split('observedv14')[1]
 cpu='cortex-'+('a53' if k=='g' else k)
 arch='aarch64_generic' if k=='g' else 'aarch64_'+cpu
 assert m['cpu']==cpu and k in ('a53','a72','a76','g') and v in pkgs and m['base_sha256']==bases[v]
 assert m['probe_sha256']==sha(w/'opt/proto/coldObserveC14.lua') and m['sha256']==sha(w/'vm/base'/('arm-'+v+'-v14'+k+'.raw'))
 assert m['start']>0 and m['end']>m['start']
 apk,=[p for p in release.glob('*'+arch+pkgs[v][0])]
 s=log(d,'install')
 assert pkgs[v][1] in log(d,'identity')
 assert apk.name+': OK' in s
 assert all(t in s for t in ['PASS core check','PASS Observe','PASS disabled','PASS ARM native timed permit '+arch,'PASS atomic timed ifname grants'])
 assert re.search(r'2\.0\.0\s+([4-9]|[1-9]\d+)\s',s)
 assert 'luci-app-proxy-guard' in log(d,'uninstall')
 assert log(d,'observer').count(m['script_sha256'])==2 and '/tmp/per-call: OK' in log(d,'observer')
 x=read(d/'checks.json')
 assert [json.loads(r[9:])for r in s.splitlines() if r.startswith('OBSERVED ')]==[x]
 a,b=x['first'],x['ready']
 assert a['main'] and all(b[n]for n in ('full','min','hb','main','supervisor','tables')) and b['workers']>=4
 assert 0<=b['time']-a['time']<61 and x['polls']>=1
 assert (x['polls']==1)==(a==b)
 counts[(v,k)]+=1
 all_rows.append(dict(run=d.name,firmware='ow'+v,architecture=arch,emulated_cpu=cpu,first_session=a['full'],first_minimal=a['min'],first_heartbeat=a['hb'],first_supervision=a['supervisor'],first_tables=a['tables'],first_process_count=a['workers'],samples=x['polls'],first_to_ready_s=round(b['time']-a['time'],3),ready_session=b['full'],ready_tables=b['tables'],ready_workers=b['workers'],all_native_assertions_after_ready=True,uninstalled=True,manifest_sha256=sha(path),log_sha256=sha(d/'install.log'),package_sha256=sha(apk)))
print('fresh boot detail',dict(counts),'full session initially absent',sum(not r['first_session'] for r in all_rows))
if os.getenv('INTERIM'):sys.exit(0)
assert counts==collections.Counter({(v,k):4 if k=='a76' else 1 for v in pkgs for k in ('g','a53','a72','a76')})
table('arm-first-boot',all_rows)
save('arm-first-boot-summary',dict(controller_duplicate_reference=dup['id'],controller_second_issue='One Lua table was referenced twice and serialized once in the diagnostic script. A fresh run recorded independent copies.',controller_retry_before_install=pre['id'],controller_issue='Serial transfer rejected an unescaped newline before installing the package',fresh_guests=len(all_rows),early_session_missing=sum(not r['first_session']for r in all_rows),early_tables_missing=sum(not r['first_tables']for r in all_rows),maximum_ready_after_s=max(r['first_to_ready_s']for r in all_rows),verified_after_ready=sum(r['all_native_assertions_after_ready']for r in all_rows)))
