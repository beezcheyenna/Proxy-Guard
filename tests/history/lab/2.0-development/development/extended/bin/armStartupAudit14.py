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
raw=o/'arm-first-attempts/arm25-fullv14a76-sample-31458a'
assert sha(raw/'manifest.json')=='1c8fb274a8614655091e46f43aeb498cc09c29cc6a68349afa0f4858fec0fcc5'
assert set(f.name for f in raw.iterdir())=={'console.log','identity.log','install.log','manifest.json','qemu.log'}
root=w/'vm/base'
media={v:sha(root/('arm-'+v+'-v14a76.raw'))for v in ['24','25']}
base={v:sha(root/('arm'+v+'.raw'))for v in ['24','25']}
pkgs={v:next(release.glob('*aarch64_cortex-a76.'+e))for v,e in [('24','ipk'),('25','apk')]}
def guest(d,v='25',ok=True):
 m=read(d/'manifest.json')
 assert m['id']==d.name and m['fw']=='arm'+v and m['cpu']=='cortex-a76' and m['accel']=='tcg'
 assert m['powered_off'] and m['stopped'] and m['status']==0 and m['ok']==ok
 assert m['sha256']==media[v] and m['end']>m['start']>=m['created']
 assert 'qemu-system-aarch64' in m['command'][0]
 assert any('file='+str(root/('arm-'+v+'-v14a76.raw'))+',format=raw,readonly=on' in x for x in m['command'])
 return m
f=guest(raw,ok=False)
rawlog=log(raw,'install')
assert f['base_sha256']==base['25'] and pkgs['25'].name+': OK' in rawlog
assert all(x in rawlog for x in ['"phase":"installed"','PASS core check',"bad argument #1 to 'assert' (value expected)"])
links=[]
for batch,n in [('arm',1),('arm-startup',2)]:
 jobs=sorted(p.parent for p in (o/batch).glob('arm25-fullv14a76-*/manifest.json'))
 assert len(jobs)==2*n
 for a,b in zip(jobs[::2],jobs[1::2]):
  im=guest(a);rb=guest(b)
  assert f['end']<im['start']<im['end']<rb['start']
  assert im['base_sha256']==base['25'] and f['base']==im['base']
  prior=w/'vm/v14/run'/a.name[-23:]/'overlay.qcow2'
  assert rb['base']==str(prior) and rb['base_sha256']==sha(prior)
  msg=log(a,'install')
  assert all(x in msg for x in [pkgs['25'].name+': OK','"phase":"installed"','PASS core check','PASS disabled','PASS Observe','PASS ARM native timed permit aarch64_cortex-a76'])
  assert re.search(r'2\.0\.0\s+([4-9]|[1-9]\d+)\s',msg)
  assert 'ready after' in log(b,'readiness') and '"version": "2.0.0"' in log(b,'boot') and '"enforcement": "off"' in log(b,'boot')
  assert 'Purging luci-app-proxy-guard (2.0.0-r1)' in log(b,'uninstall')
  links.append(dict(install=a.name,reboot=b.name,installed=True,core=True,session=True,tables=True,permit=True,disabled=True,uninstalled=True,install_manifest=sha(a/'manifest.json'),reboot_manifest=sha(b/'manifest.json'),log_sha256=sha(a/'install.log')))
assert len(links)==3
print('strict A76 installation and reboot pairs',len(links))
if os.environ.get('STRICT_ONLY'):sys.exit(0)
stage,=[p.parent for p in (o/'arm-instrumented').glob('arm25-observedv14a76-*/manifest.json')]
init=guest(stage,'25',False)
assert sha(stage/'manifest.json')=='1447ef9d27ce31bfc0b58731ef3f7b5cd9ed46f08f99ff96b4dae8bb2715e7f8'
assert init['base_sha256']==base['25'] and init['probe_sha256']==sha(w/'opt/proto/observeArm14.lua')
assert not list(stage.glob('cycle-*')) and 'base64: not found' in log(stage,'observer') and 'PASS core check' in log(stage,'install')
rows=[]
for ver in ['25','24']:
 d,=[p.parent for p in(o/'arm-timing-b').glob('arm'+ver+'-observedv14a76-*/manifest.json')]
 m=guest(d,ver)
 assert m['base_sha256']==base[ver] and m['probe_sha256']==sha(w/'opt/proto/observeArm14.lua')
 assert 'PASS core check' in log(d,'install') and (d/'uninstall.log').stat().st_size
 measurements=read(d/'measurements.json')
 assert len(measurements)==12
 for i,x in enumerate(measurements,1):
  assert x['cycle']==i and x==json.loads(next(k for k in log(d,'cycle-%02d'%i).splitlines()if k.startswith('{')))
  assert (d/('stop-%02d.log'%i)).is_file()
  b=x['before'];e=x['first_worker'];h=x['first_health'];r=x['ready'];s=x['first_session']
  assert not b['session'] and not b['minimal'],(i,b)
  if i==1:assert not any(b[k]for k in ('worker','heartbeat','supervision','daemon_pid','fast_pid','heartbeat_pid','supervisor_pid')),(i,b)
  elif b['daemon_pid'] or b['worker']:
   assert e['session']==False and e['minimal']==False and e['process_count']==0,(i,b,e)
  assert e['worker'] and s['session'] and all(h[k] for k in ('worker','supervision','heartbeat'))
  assert all(r[k]for k in ('worker','supervision','heartbeat','session','minimal','tables'))
  assert r['process_count']>=4 and b['ts']<=e['ts']<=h['ts']<=r['ts']<=b['ts']+68
  assert b['ts']<=s['ts']<=r['ts']
  rows.append(dict(run=d.name,firmware='ow'+ver,cycle=i,fresh_start=(i==1),prior_worker_marker=b['worker'],prior_pid_file=b['daemon_pid'],prior_session=b['session'],first_worker_full_session=e['session'],first_worker_minimal_session=e['minimal'],first_worker_heartbeat_pid=e['heartbeat_pid'],first_worker_observer_pid=e['fast_pid'],first_worker_tables=e['tables'],first_worker_processes=e['process_count'],health_session=h['session'],session_relative_to_worker_s=round(s['ts']-e['ts'],3),health_relative_to_worker_s=round(h['ts']-e['ts'],3),settled_after_worker_s=round(r['ts']-e['ts'],3),ready_session=r['session'],ready_tables=r['tables'],ready_processes=r['process_count'],evidence_sha256=sha(d/('cycle-%02d.log'%i))))
table('arm-startup-observations',rows)
details=dict(observer_setup_failed_before_cycles=init['id'],observer_setup_reason='Transfer helper missing, replaced with shell printf and SHA-256 before measurement',cpu='cortex-a76',first_install_failed_check=raw.name,first_manifest_sha256=sha(raw/'manifest.json'),first_log_sha256=sha(raw/'install.log'),first_install_succeeded=True,first_core_check_succeeded=True,first_combined_native_assertion_failed=True,first_exact_function_known=False,install_reboot_pairs=links,firmware_media_sha256=media,base_sha256=base,package_sha256={v:sha(p)for v,p in pkgs.items()},cycles=len(rows),fresh_session_absent=sum(r["fresh_start"] and not r["first_worker_full_session"]for r in rows),restart_prior_marker=sum(r["prior_worker_marker"] for r in rows),first_worker_session_absent=sum(not r['first_worker_full_session'] for r in rows),first_worker_tables_absent=sum(not r['first_worker_tables'] for r in rows),settled_ok=sum(r['ready_session'] and r['ready_tables']for r in rows))
save('arm-startup-review',details)
print('A76 readiness',len(rows),'early session absent',details['first_worker_session_absent'],'early tables absent',details['first_worker_tables_absent'],'stable ok',details['settled_ok'])
