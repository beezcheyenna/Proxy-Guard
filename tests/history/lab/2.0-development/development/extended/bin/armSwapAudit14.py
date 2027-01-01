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
for mf in sorted((o/'arm-swap').glob('*/manifest.json')):
 m=read(mf);d=mf.parent
 if os.getenv('INTERIM')and not m.get('stopped'):continue
 assert m['id']==d.name and m['stopped'] and m['powered_off']and m['status']==0
 tag=m['fw'][-2:]+'-'+m['case']
 run_source=w/'build/arm-switch14' if m['iteration']=='first'else source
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
 if not m['ok']:
  assert m['iteration']=='first'and m['case']=='g' and m['test_rc']==1
  assert sha(mf)=={'24':'d26ff40e97f679a390845018eff88ebf0e3b9ec062ca4e634061ac8b71572b3f','25':'691b16a8591158a3ec27172c1588013c139dc7626fb3f62a825c59990b71dd1a'}[ver]
  assert sha(install)==m['install_sha256']=={'24':'91b909a49806294f15c217bf403eb67a28e8b95e08713f08a5436bdf02cb8713','25':'4a5d4d0100a28b52fe8d626c67e3df42093186a211a5eff19734301953831b43'}[ver]
  assert install.read_text().rstrip().endswith('FAIL stage upgrade status\n2.0.0\noff')
  assert 'PASS state modified 1.0.2 off' in install.read_text() and 'STEP upgrade' in install.read_text()
  assert m['script_sha256']==sha(base/'install.sh')==sha(w/'opt/proto/arm-swap14.sh')
  assert m['controller_sha256']==sha(w/'bin/armSwapRun14.py')
  errors.append(dict(run=m['id'],architecture=arch,series=ver,controller=m['controller_sha256'],script=m['script_sha256'],manifest=sha(mf),exit_status=m.get('test_rc')))
  print('initial',m['id'],m.get('test_rc'))
  continue
 assert m['script_sha256']==sha(base/'install.sh')==sha(w/'opt/proto/arm-startcheck14.sh')
 assert m['controller_sha256']==sha(w/'bin/armStartRun14.py')
 assert m['iteration'] in ('verify','cores')
 assert m['test_rc']==0 and m['install_sha256']==sha(install)
 s=install.read_text()
 assert 'PASS clean base '+arch in s and 'PASS dependency stage' in s and 'PASS removed '+arch in s
 seen=re.findall(r'(?m)^PASS state (\w+) (\d[.]\d[.]\d) off (\d+)$',s)
 assert [(k,v)for k,v,n in seen]==[(k,'1.0.2' if k in ('original','modified','rollback')else'2.0.0')for k in ('original','modified','upgrade','reinstall','rollback','forward','restarted')]
 assert {k:int(n)for k,v,n in seen}==m['polls'] and all(0<int(n)<=80 for k,v,n in seen)
 assert not re.search(r'^(FAIL|ERROR:)|segfault|uncaught exception|general protection fault|unhandled.*fault|invoked oom-killer|kernel panic|stack traceback:',s+'\n'+log(d,'system'),re.I|re.M)
 if ext=='apk':
  assert old.name+': OK' in s and new.name+': OK' in s
  assert sha(base/'keys/new.pem')==sums['proxy-guard-local.pem']
  assert sha(base/'keys/old.pem')=='7424bdcdc311be01daa6569abeb8e361f087d9c20539adaf10da6ac7eb6ccd72'
  script=(base/'install.sh').read_text()
  assert '--keys-dir /mnt/pg/keys'in script and '/etc/apk/keys'not in script
  for ix,record in idx.items():
   assert sha(base/'feeds'/ix/'packages.adb')==record['sha256']
  for v in depsinfo['apk'].values():assert sha(base/'feeds'/v['repo']/v['file'])==v['sha256']
 else:
  for file,v in depsinfo['ipk'].items():assert sha(base/'deps'/file)==v['sha256']
 session_steps=re.findall(r'(?m)^PASS session (\w+) (\d+)$',s)
 observations={key:mode for mode,key in re.findall(r'(?m)^OBS (running|stopped) (\w+)$',s)}
 assert {a for a,b in session_steps}==set(observations)=={'upgrade','reinstall','forward','restarted'}
 assert observations['restarted']=='running' and observations['upgrade']=='stopped'
 assert all(0<int(b)<=80 for a,b in session_steps)
 rcodes.append((tag,observations))
 for k,v,n in seen:step_rows.append(dict(run=m['id'],series=ver,architecture=arch,operation=k,version=v,enforcement='off',ready_poll=int(n),configured=k!='original',precheck_service=observations.get(k),session_verified=k in observations))
 phase='dependencies'
 for line in s.splitlines():
  if line.startswith('STEP '):phase=line.split()[1]
  if line.startswith('PASS state '):phase='after-'+line.split()[2]
  if "kill: can't kill pid" in line or 'ubus call service delete' in line:
   if 'kill:' in line:
    assert 'No such process' in line,line[:72]
    notice='process already exited'
   else:
    assert 'Not found'in line
    notice='no registered instance to stop'
   diagnostics.append(dict(arch=arch,series=ver,run=m['id'],phase=phase,notice=notice))
 rows.append(dict(series=ver,format=ext.upper(),architecture=arch,guest_cpu=m['cpu'],accel='tcg',run=m['id'],initial=old.name,installed=new.name,disabled=True,upgrade=True,reinstall=True,rollback=True,forward=True,service_restart=True,removed=True,custom_config_byte_identical=True,base_configs_preserved=True,checks=len(seen),source_sha256=sha(old),package_sha256=sha(new),manifest_sha256=sha(mf),log_sha256=sha(install),system_sha256=sha(d/'system.log')))
 print('verified',ver,arch,len(seen))
if os.getenv('INTERIM'):sys.exit(0)
assert len(rows)==8 and {q['series']+'-'+q['architecture'] for q in rows}=={ver+'-'+arch for ver in ('24','25')for arch in ('aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76')}
assert len(step_rows)==56
assert len(errors)==2 and {x['series']for x in errors}=={'24','25'}
for error in errors:
 case,=[r for r in rows if r['series']==error['series']and r['architecture']=='aarch64_generic']
 error.update(reason='The first test required a running native session with protection off before requesting service start. The RPC already reported 2.0.0 off.',repeat_run=case['run'],session_checked_after_start=True)
assert len(rcodes)==8
table('arm-upgrade',rows);table('arm-upgrade-steps',step_rows)
save('arm-upgrade-context',dict(versions=['1.0.2','2.0.0'],guests=len(rows),initial_runs=errors,installer_messages=diagnostics,separate_apk_test_key_directory=True,active_traffic=False,independent_architecture_selection=True,dependencies=depsinfo,arm25_indexes=idx,unchanged_library_contents=sorted(dif),checked_files=sum(len(q)for q in entire['dependency_compare'].values()),controller_sha256=sha(w/'bin/armStartRun14.py'),guest_script_sha256=sha(w/'opt/proto/arm-startcheck14.sh')))
