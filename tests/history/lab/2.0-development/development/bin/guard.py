"""Disposable, data volume only. Each stage gets a fresh copy-on-write guest."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import traceback
B=P(os.environ['W'])
fw,kind,*flags=sys.argv[1:];group='stability'
assert group in ['stability','ops'] and fw in FW and re.fullmatch('[a-z0-9-]+',kind)
args=dict(t.split('=',1) for t in flags)
S=B/group;data(S)
driver=S/(args.get('driver','driver')+'.py')
def qmp_wakeup(g):
 # This is scoped strictly to this disposable QEMU guest. Never alter host power state.
 import contextlib
 while g.proc and g.proc.poll() is None and not getattr(g,'stopwatch',False):
  try:
   state=g.qmp('query-status')
   if state.get('status')=='suspended':
    at=time.monotonic();time.sleep(float(args.get('sleep','9')))
    response=g.qmp('system_wakeup')
    row=dict(t=at,woken=time.monotonic(),status=state,response=response)
    with (g.ev/'wake.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
  except Exception as e:
   if g.proc and g.proc.poll() is None and not getattr(g,'stopwatch',False):
    with (g.ev/'wake-errors.log').open('a') as f:f.write(str(e)+'\n')
  time.sleep(.025)
def one(base,cold=0,parent=None):
 g=Guest(fw,('re'+str(cold)+'-' if cold else '')+kind,base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=int(args.get('cpu','3')),mem=int(args.get('mem','1536')),bucket=group)
 if 'altkernel' in args:
  assert args.get('driver') in ('h04pw','h04cap','h04deep','h04cycle','h04wire','h04fault','h04notify','h04fault2','h04plain','h04micro','h04guard') and fw in ('ow24','ow25')
  path=P(os.environ['R'])/'build/wake'
  kernel,=(path/'extracted/boot').glob('vmlinuz-*')
  initrd=path/'lab.cpio.gz'
  g.args.extend(['-kernel',str(kernel),'-initrd',str(initrd),'-append','root=/dev/vda2 ro console=ttyS0,115200n8 rootwait panic=5'])
  g.rec.update(alternate_kernel=kernel.name,kernel_hash=sha(kernel),initrd_sha256=sha(initrd))
 img=g.w/'evidence.raw'
 with img.open('xb') as fp:fp.truncate(int(args.get('size','164'))*2**20)
 stage=g.w/'input';stage.mkdir()
 if args.get('driver')=='opsrecovery':
  shutil.copytree(P(os.environ['W'])/'build/recovery',stage/'recovery')
  assert (stage/'recovery/packages.adb').is_file()
 if args.get('driver')=='hooks':shutil.copyfile(P(os.environ['W'])/'build/package/Makefile',stage/'Makefile')
 if kind=="expiry":
  for z in ("10-initial","20-native-expiry","30-v6-quick"):shutil.copyfile(P(os.environ["E"])/"clients/queue-set-a"/(z+".py"),stage/(z+".py"))
 if kind=='suites':
  shutil.copytree(P(os.environ['W'])/'src/tests',stage/'tests')
 for helper,name in [('engine_all','engine'),('engine_all','engine_all'),('pw','pw')]:shutil.copyfile(S/(helper+'.py'),stage/(name+'.py'))
 shutil.copyfile(P(os.environ['W'])/'src/tests/native_guarded_suspend.py', stage/'native_guarded_suspend.py')
 for name in ('pm-functions','functions'):shutil.copyfile(B/'build/wake/extracted/usr/lib/pm-utils'/name,stage/name)
 shutil.copyfile(driver,stage/'driver.py')
 shutil.copyfile(driver,g.ev/'driver.py')
 shutil.copyfile(P(__file__),g.ev/'launch.py')
 run('mkfs.ext4','-Fq','-m0','-d',stage,'-L','PGEVIDENCE',img)
 evidence(g,img)
 g.rec.update(group=group,scenario=kind,flags=flags,cold=cold,parent=parent,test_sha256=sha(stage/'driver.py'),base_sha256=sha(g.base))
 try:
  phase(g,'boot');print(g.id,flush=True);g.boot()
  if cold and group=='stability':
   g.do('set -e; test -f /etc/pgvm-fixture; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -t ext4 -o ro /dev/vdb /mnt/pg-test; mount -t ext4 /dev/vde /mnt/pg-evidence; cat /proc/sys/kernel/random/boot_id; cat /proc/uptime; ip route','identity.txt')
  else:g.inventory();init(g)
  if not cold and args.get('pre','guard')=='guard':step(g,'before','sh /mnt/pg-test/verify.sh',95)
  if not cold and 'client'in args:
   if kind in ('dnsmasq','shifted'):
    step(g,'client-deps','sh /mnt/deps/install.sh client',240)
    step(g,'client-install','sh /mnt/pg-clients/install.sh pwx fixture',300)
    step(g,'network','python3 -B -u /tmp/pg_latest_fixture.py setup',150)
    if kind=='shifted':
     g.do('python3 -c '+shlex.quote("import socket,time; s=socket.socket(); s.bind(('127.0.0.1',15353)); s.listen(1); time.sleep(480)")+' </dev/null >/mnt/pg-evidence/occupy.log 2>&1 & echo $! >/tmp/occupy.pid; sleep 1; kill -0 $(cat /tmp/occupy.pid)')
    step(g,'client-start','set -e; uci set passwall.@global[0].dns_shunt=dnsmasq; uci commit passwall; python3 -B -u /tmp/pg_latest_fixture.py client pwx',215)
   elif 'altkernel' in args:
    assert args['client']=='pwx'
    step(g,'client-install','sh /mnt/pg-clients/install.sh pwx fixture',310)
    step(g,'client-start','python3 -B -u /tmp/pg_latest_fixture.py configure pwx',360)
   else:client_install(g,args['client'])
   if kind=='delay':step(g,'delay-setup','set -e; uci set passwall.@global_delay[0].start_delay=6; uci commit passwall; /etc/init.d/passwall restart',165)
   if kind=='expiry':step(g,'list-policy','set -e; uci set passwall.@global[0].use_proxy_list=1; uci set passwall.@global[0].use_block_list=1; uci commit passwall; /etc/init.d/passwall restart',165)
   if args.get('activate','1')=='1':step(g,'active','python3 -B -u native_log_recovery_setup.py passwall /mnt/pg-evidence/setup',175)
  wakeup='0'
  if args.get('driver','').startswith("h04"):
   g.rec['wakeup_support']=g.qmp('query-current-machine')
   wakeup=str(int(bool(g.rec['wakeup_support'].get('wakeup-suspend-support'))))
   threading.Thread(target=qmp_wakeup,args=(g,),daemon=True).start()
  step(g,'scenario','PG_QMP_WAKEUP='+wakeup+' PYTHONPATH=/mnt/pg-test/tests PG_TEST_CERT_KEY=ecdsa python3 -B -u /mnt/pg-evidence/driver.py '+(fw+' '+args['label'] if 'label'in args else kind+' '+str(cold)),int(args.get('limit','560')))
  g.rec['ok']=True
 except BaseException as exc:
  g.rec.update(error=str(exc),failure_phase=g.rec.get('phase'));traceback.print_exc()
 finally:
  try:
   if not cold:step(g,'after','cp -r /var/run/proxy-guard /mnt/pg-evidence/final; grep USE_TABLES /tmp/etc/passwall/var || :; logread | tail -80; sync',60)
   g.do('cat /proc/uptime; df -h / /mnt/pg-evidence; sync','end.txt')
  except BaseException as e:g.rec['after_error']=str(e);g.rec['ok']=False
  g.stopwatch=True;g.stop()
  try:export(g,img)
  except Exception as e:g.rec['export_error']=str(e);g.rec['ok']=False
  g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
 print(g.id,g.rec['ok'],g.rec.get('error',''),g.rec.get('powered_off'),flush=True)
 assert g.rec['ok'] and g.rec.get('powered_off') and g.rec.get('stopped')
 return g
if 'altkernel' in args:
 assert sha(PREP/(fw+'-wakebase.qcow2'))==json.loads((PREP/(fw+'-wakebase.json')).read_text())['sha256']
 g=one(PREP/(fw+'-wakebase.qcow2'))
else:g=one((PREP if args.get('pre','guard')=='guard' else P(os.environ['VROOT'])/'prepared')/(fw+'-'+args.get('pre','guard')+'.qcow2'))
for i in range(int(args.get('cold','0'))):
 run('qemu-img','check','-q',g.disk);g.disk.chmod(0o400)
 g=one(g.disk,i+1,g.id)
