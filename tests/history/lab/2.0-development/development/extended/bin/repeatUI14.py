if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import time,signal
E=P(os.environ['E'])
assert E==O/'ui' and P.cwd()==E
fw,scenario,revision=sys.argv[1:4]
assert fw in ['ow24','ow25'] and re.fullmatch('[a-z0-9-]{2,20}',scenario)
assert re.fullmatch('[a-z0-9-]{2,16}',revision)
bucket='ui-delay-repeat';tag=fw+'-'+scenario+'-'+now()+'-'+secrets.token_hex(2)
driver=E/(tag+'.raw')
with driver.open('xb') as f:f.truncate(18*2**20)
run('mkfs.ext4','-Fq','-m0','-L','PGWIZ','-d',E/revision,driver)
driver.chmod(0o400)
online=False;clients=scenario.startswith('ports')
ro=media(fw)+[driver]
if clients:ro.append((D/'clients'/('client-stage-'+fw+'.raw')).resolve())
g=Guest(fw,scenario,PREP/(fw+'-guard.qcow2'),ro,cpu=2,mem=1536,bucket=bucket)
g.peer=True
v=P(os.environ['VROOT'])/'browser'
b=Guest('browser',scenario,v/'ubuntu-browser.qcow2',[v/'browser.raw',v/'browser-runtime.raw',driver],cpu=3,mem=2880,bucket=bucket)
b.peer=True;b.args[b.args.index('-netdev')+1]='stream,id=private,server=off,addr.type=unix,addr.path='+str(g.w/'lan.sock')
b.args[b.args.index('-device')+1]='virtio-net-pci,netdev=private,mac=02:00:5e:02:00:65,romfile='
b.rec.update(router=g.id);g.rec.update(browser=b.id)
for vm in (b,g):
 vm.rec.update(revision=revision,driver=str(driver.name),driver_hash=sha(driver),scenario=scenario)
img=evidence(b)
def snapshot(label):
 assert re.fullmatch('[a-z0-9-]{2,70}',label)
 for attempt in range(2):
  raw=g.do('python3 -B /mnt/wiz/snap.py',label+('.retry' if attempt else '')+'.txt',26)
  try:
   j=json.loads(next(line for line in raw.splitlines() if line.startswith('{"uptime"')));break
  except Exception:
   if attempt:raise
 save(g.ev/(label+'.json'),j)
 s=j['status'];print(now(),label,s.get('mode'),s.get('enforcement'),j['config_sha256'][:7],j['pending'],flush=True)
def relay():
 b.do("cd /mnt/ui-export; ( sh /mnt/ui-driver/start.sh "+scenario+"; echo $? > result ) </dev/null >/dev/null 2>&1 &")
 seen=[];start=time.monotonic()
 while time.monotonic()-start<2450:
  value=b.do("cd /mnt/ui-export; if test -e result; then echo done-$(cat result); elif test -f step; then cat step; fi")
  if re.fullmatch('done-[0-9]+',value):
   print(now(),value,b.do('cd /mnt/ui-export; tail -c 1900 browser.log; sync'),flush=True)
   b.rec.update(checkpoints=seen,result=value)
   return value=='done-0'
  if re.fullmatch('[a-z0-9-]{2,70}',value) and value not in seen:
   seen.append(value)
   if value.endswith('-badon'):g.do('touch /tmp/pg-ui-down')
   elif value.endswith('-badoff'):g.do('rm -f /tmp/pg-ui-down')
   elif value.endswith('-addpw'):
    g.do('set -e; sh /mnt/wiz/addpw.sh','passwall-install.txt',240)
   snapshot(value)
   b.do("cd /mnt/ui-export; touch ack-"+value)
   if value.endswith('-end') or value.endswith('-error'):
    print(now(),b.do("cd /mnt/ui-export; tail -c 550 browser.log"),flush=True)
  time.sleep(.32)
 raise TimeoutError('browser orchestration timeout')
def additional_setup():
 if clients:
  g.do('set -e; mount -t ext4 -o ro /dev/vde /mnt/pg-clients; sh /mnt/wiz/nikki.sh','nikki-install.txt',350)
 if scenario.startswith('delay') or scenario.startswith('ports'):
  g.do('( python3 -Bu /mnt/wiz/local.py ) </dev/null >/tmp/pg-ui-local.log 2>&1 &')
  g.do("set -e; n=0; while ! test -e /tmp/pg-ui-ready; do n=$((n+1)); if [ $n -gt 58 ]; then tail -c 1300 /tmp/pg-ui-local.log; exit 2; fi; sleep 1; done; cat /mnt/pg-evidence/fixture-readiness.jsonl; tail -c 900 /tmp/pg-ui-local.log",'fixture.txt',70)
signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
ready=False;bready=False
try:
 g.boot();mounts(g,'mkdir -p /mnt/wiz; mount -o ro /dev/vdd /mnt/wiz')
 g.do('set -e; sh /mnt/pg-test/verify.sh; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; cat /etc/openwrt_release; uname -r','prepare.log',95)
 ready=True;print(now(),'router prepared',flush=True)
 additional_setup()
 b.boot()
 g.do('set -e; ip addr show; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; curl -sSI --max-time 7 http://10.77.0.1/cgi-bin/luci/; ubus call proxy_guard setup_discover; ubus call proxy_guard setup_info','local.log')
 b.do('set -e; mkdir -p /mnt/ui-export /mnt/ui-driver; mount -o ro /dev/vdd /mnt/ui-driver; mount /dev/vde /mnt/ui-export; uname -a; ip -br a','identity.txt')
 bready=True;snapshot('original');ok=relay()
 snapshot('finished')
 b.rec['ok']=g.rec['ok']=ok
except Exception as e:
 g.rec['error']=b.rec['error']=str(e)[:300];raise
finally:
 try:
  if ready:
   g.do('set -e; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; python3 -B /mnt/pg-test/check.py; cat /proc/uptime; sync','integrity-after.txt')
   if clients or scenario.startswith('delay'):
    g.do('tail -c 2800 /tmp/pg-ui-local.log; test ! -f /tmp/pg-ui-ports.jsonl || tail -n 160 /tmp/pg-ui-ports.jsonl','fixture-after.txt')
  if bready:b.do('set -e; ip -br addr; test -z "$(ip route show default)"; test -z "$(ip -6 route show default)"; sync','isolated-after.txt')
 finally:
  try:b.stop()
  finally:g.stop()
  if img.exists():export(b,img)
  for vm in [g,b]:
   if not vm.rec.get('start'):continue
   check(vm.rec['stopped'] and vm.rec.get('powered_off') and vm.rec.get('status')==0,'unclean shutdown')
   run('qemu-img','check','-q',vm.disk)
   vm.rec['overlay_checked']=True;save(vm.ev/'manifest.json',vm.rec)
  print(now(),'shutdown complete; overlay checks OK',flush=True)
sys.exit(0 if b.rec.get('ok') else 2)
