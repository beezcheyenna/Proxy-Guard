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

source=w/'build/arm-switchB14';entire=read(source/'sources.json')
releases=entire['releases'];deps=w/'build/arm-swap-deps14'
idx=read(deps/'indexes/summary.json')
assert len(idx)==4 and len(releases)==8
for k,meta in idx.items():
 assert meta['verified'] and sha(deps/'indexes'/k/'packages.adb')==meta['sha256']
depsinfo=read(deps/'match.json')
assert len(depsinfo['apk'])==8 and len(depsinfo['ipk'])==9
dif={k for k,d in depsinfo['apk'].items() if d['prior_sha256']!=d['sha256']}
assert dif==set(entire['dependency_compare'])=={'luci-lib-nixio','luci-lib-jsonc'}
diagnostics=[];rcodes=[];rows=[];errors=[];step_rows=[]
sums={k:v for v,k in [x.split('  ')for x in (release/'SHA256SUMS').read_text().splitlines()]}
assert sha(release/'SHA256SUMS')=='dc5877b6327835c97a0e8e2d4f01a04b28d09edf830439f9d3546622e5c42f13'
for mf in sorted((o/'arm-live').glob('*/manifest.json')):
 m=read(mf);d=mf.parent
 if os.getenv('INTERIM')and not m.get('stopped'):continue
 assert m['id']==d.name and m['stopped'] and m['powered_off']and m['status']==0
 tag=m['fw'][-2:]+'-'+m['case']
 run_source=w/'build/arm-live14' if m['iteration']=='initial' else source
 detail=read(run_source/'sources.json')['releases'][tag]
 assert all(detail[k]==releases[tag][k]for k in ('arch','series','old_sha256','new_sha256'))
 assert m['info']==detail
 ver=detail['series'];arch=detail['arch']
 assert m['fw']=='arm'+ver and m['cpu']==('cortex-a53' if arch=='aarch64_generic'else arch[8:]) and m['accel']=='tcg'
 args=m['command']
 assert args[0]=='qemu-system-aarch64'and args[args.index('-nic')+1]=='none'
 assert m['base_sha256']==sha(w/'vm/base'/(m['fw']+'.raw'))
 assert m['sha256']==detail['sha256']==sha(w/'vm/base'/detail['filename'])
 ext='apk'if ver=='25'else'ipk'
 new,=release.glob('*'+arch+'.'+ext)
 assert detail['new_sha256']==sums[new.name]==sha(new)
 base=run_source/tag
 assert detail['checks']==sha(base/'checksums')
 for line in (base/'checksums').read_text().splitlines():
  h,name=line.split('  ./');f=base/name
  assert base in f.resolve().parents and sha(f)==h
 assert sha(base/'new'/new.name)==sha(new)
 old,=(base/'old').glob('*.'+ext)
 assert sha(old)==detail['old_sha256']==('c5e0ddf40de2034fa6d883f670533300a038cf0350e66913c31b555efaf9d691'if ext=='apk'else'67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710')
 install=d/'install.log'
 if m['iteration']=='initial':
  assert not m['ok'] and m['test_rc']==1 and m['case']=='g' and sha(mf)=={'24':'ce3d6d49726c7f07577da0fd04dcb9497a6d5ab30615c8c66d07102d2c6da2c4','25':'94ae27ad070e9b1f3935c7d34a4de4dde042edc56b65ae0992b4910ed0132507'}[ver]
  assert sha(install)=={'24':'5811258c1a405eff9955fa2d9380fc355e29fa098345ed58eb4a64365ee6d9e9','25':'995bae65e711532deb68d4b65ed6e3ea1a2a603fb1688ef0d268ae6fd4daa2f0'}[ver]
  assert m['controller_sha256']==sha(w/'bin/armLiveRun14.py') and m['script_sha256']==sha(w/'opt/proto/arm-live14.sh')
  assert sha(base/'control.lua')==sha(w/'opt/proto/arm-live14.lua')
  original=(base/'install.sh').read_text()
  assert original.replace('  sleep 0.25',"  ucode -e 'sleep(250);'")== (w/'opt/proto/arm-liveB14.sh').read_text()
  raw=install.read_text()
  assert "sleep: invalid number '0.25'"in raw and 'GATE_WINDOW'not in raw and 'PASS verified failure of both local TLS targets after upgrade'in raw
  errors.append(dict(run=m['id'],series=ver,issue='Subsecond sleep unsupported by the test guest shell. Repeated with the same nominal sampling delay via ucode.',manifest_sha256=sha(mf),original_sha256=sha(install)))
  print('retained',m['id'])
  continue
 assert m['controller_sha256']==sha(w/'bin/armLiveRunB14.py')
 assert m['script_sha256']==sha(base/'install.sh')==sha(w/'opt/proto/arm-liveB14.sh')
 assert sha(base/'control.lua')==sha(w/'opt/proto/arm-live14.lua')
 assert sha(base/'lab-only')=='2fe70fefe4650191951457fcec2a09156b7dfe3ea639a00a6df6c4d4f0cfd961'
 assert m['ok']and m['test_rc']==0 and m['install_sha256']==sha(install),m['id']
 s=install.read_text()
 assert 'PASS dependency stage' in s and 'PASS clean base '+arch in s and 'PASS stock system initialization and loopback'in s
 assert 'PASS removed '+arch in s and 'PASS clean removal with active policy'in s
 assert all(('SERVED '+target+' '+state)in s for target in ('www.gstatic.com','connectivity-check.ubuntu.com') for state in ('204','503'))
 assert not re.search(r'^(FAIL|ERROR:)|segfault|uncaught exception|general protection fault|unhandled.*fault|invoked oom-killer|kernel panic|stack traceback:',s+'\n'+log(d,'system'),re.I|re.M)
 if ext=='apk':
  assert old.name+': OK' in s and new.name+': OK' in s
  assert sha(base/'keys/new.pem')==sums['proxy-guard-local.pem']
  assert sha(base/'keys/old.pem')=='7424bdcdc311be01daa6569abeb8e361f087d9c20539adaf10da6ac7eb6ccd72'
  for name,detail in idx.items():assert sha(base/'feeds'/name/'packages.adb')==detail['sha256']
  for v in depsinfo['apk'].values():assert sha(base/'feeds'/v['repo']/v['file'])==v['sha256']
 else:
  for file,v in depsinfo['ipk'].items():assert sha(base/'deps'/file)==v['sha256']
 sections=re.split(r'(?m)^STEP (?:upgrade|reinstall|remove)$',s)
 assert len(sections)==4 and re.findall(r'(?m)^STEP (\w+)$',s)==['upgrade','reinstall','remove']
 assert 'PASS released package live block'in sections[0]and 'PASS both targets returned HTTP 503 before upgrade'in sections[0]
 assert 'PASS verified failure of both local TLS targets after upgrade'in sections[1]
 assert 'PASS all sampled kernel permits closed across upgrade'in sections[1]
 assert 'PASS automatic restoration after upgrade'in sections[1]
 assert 'PASS healthy reinstall then second outage'in sections[2]and 'PASS user settings preserved after active replacement and reinstall'in sections[2]
 assert 'PASS clean removal with active policy'in sections[3]
 assert re.findall(r'(?m)^PASS (allowing|blocked) matches nftables$',s)==['allowing','blocked','blocked','blocked','allowing','allowing','blocked']
 assert re.findall(r'(?m)^PASS native roles live (\w+)$',s)==['blocked','recover','recheck']
 line,=re.findall(r'(?m)^GATE_WINDOW (\d+) (\d+) (\d+) (\d+) (\d+) ([\d.]+) ([\d.]+)$',s)
 samples,denied,granted,unavailable,unknown,seconds,gap=line
 assert samples==denied and m['samples']==int(samples)>=8 and (granted,unavailable,unknown)==('0','0','0')
 assert float(seconds)==m['elapsed_s']>1 and float(gap)==m['largest_interval_s']>0
 rows.append(dict(series=ver,architecture=arch,cpu=m['cpu'],emulator=m['accel'],run=m['id'],previous_blocked=True,upgrade=True,sample_count=int(samples),blocked_set_samples=int(denied),permitted_set_samples=int(granted),unreadable=int(unavailable)+int(unknown),sampling_span_s=float(seconds),largest_sampling_gap_s=float(gap),failed_probes_after_upgrade=2,restored_probes_after_upgrade=2,automatic_recovery=True,enabled_reinstall=True,repeat_blocked=True,removed=True,config_preserved=True,initial_sha256=sha(old),current_sha256=sha(new),manifest_sha256=sha(mf),log_sha256=sha(install),system_sha256=sha(d/'system.log')))
 print('verified active',ver,arch,samples,seconds,gap)
if os.getenv('INTERIM'):sys.exit(0)
assert len(rows)==8 and len({(r['series'],r['architecture'])for r in rows})==8
assert sum(r['permitted_set_samples']+r['unreadable']for r in rows)==0
assert len(errors)==2 and {k['series']for k in errors}=={'24','25'}
for item in errors:
 matches=[r for r in rows if r['series']==item['series']and r['architecture']=='aarch64_generic']
 assert len(matches)==1
 item['corrected_repeat']=matches[0]['run']
table('arm-protected-upgrade',rows)
save('arm-protected-summary',dict(guests=len(rows),previous_version='1.0.2',current_version='2.0.0',tls_targets=2,states=['204','503','204','503'],sampling_only=True,initial_runs=errors,checks='sampled kernel permit membership and live RPC state on isolated ARM emulation',samples=sum(r['sample_count']for r in rows),misses=0,controller_sha256=sha(w/'bin/armLiveRunB14.py'),job_sha256=sha(w/'opt/proto/arm-liveB14.sh'),fixture_sha256=sha(w/'opt/proto/arm-live14.lua')))
