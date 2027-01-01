if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import shlex,traceback
names={'pwxr':'passwall','pwsr':'passwall','pwx':'passwall','pws':'passwall','p2x':'passwall2','p2s':'passwall2','ocr':'openclash','oct':'openclash','nkr':'nikki','nkt':'nikki','hpr':'homeproxy','hpt':'homeproxy'}
NOCLIENT={'setup','discovery','heartbeat_api','set_expiry_precision','profile_cache','standard_install','upgrade','tls_policy','clock_recovery_order','pending_probe_policy'}
HB_CASES=['hb_combined_blocks', 'hb_reload', 'hb_superseded', 'hb_api_scope', 'hb_lock_revoke', 'hb_timeout', 'hb_web_exit_timeout', 'hb_interval', 'hb_critical_state', 'hb_status_cache', 'hb_logs', 'hb_log_rotation', 'hb_log_fifo', 'hb_lock', 'hb_lock_expired', 'hb_api_uuid_rotate', 'hb_offload_software', 'hb_offload_hardware', 'hb_offload_live', 'hb_bridge_filter', 'hb_clock_recovery_order', 'hb_clock_shared_grant', 'hb_schedule', 'hb_clock', 'hb_cross_midnight']
NOCLIENT.update(HB_CASES)
NOCLIENT.add('early_api')
def evidence(g,img=None):
 file=img or (g.w/'evidence.raw')
 if not img:
  with file.open('xb') as f:f.truncate(192*2**20)
  run('mkfs.ext4','-Fq','-m0','-L','PGEVIDENCE',file)
 g.args.extend(['-drive','if=virtio,format=raw,file='+str(file)])
 g.rec['evidence_disk']=str(file)
 return file
def export(g,img):
 data(img)
 dest=g.ev/'evidence';dest.mkdir()
 with (g.ev/'extract.log').open('wb')as f:
  run('debugfs','-R','rdump / '+str(dest),img,stdout=f,stderr=f)
def phase(g,name):
 g.rec.update(phase=name,updated=time.time());save(g.ev/'manifest.json',g.rec);print(now(),name,flush=True)
def step(g,name,cmd,limit=550):
 phase(g,name)
 rc,s=g.cmd('cd /mnt/pg-test/tests && export PG_TEST_LOGIN=/tmp/pg-latest-login.json PYTHONDONTWRITEBYTECODE=1 && ( '+cmd+' ) > /mnt/pg-evidence/'+name+'.log 2>&1; rc=$?; tail -c 1300 /mnt/pg-evidence/'+name+'.log; exit $rc',limit)
 (g.ev/(name+'.tail')).write_text(s+'\n');print(s[-480:]);g.rec[name+'_rc']=rc
 check(rc==0,'guest failure in '+name+' rc '+str(rc))
def init(g):
 mounts(g,'mount -t ext4 -o ro /dev/vdd /mnt/pg-clients; mount -t ext4 /dev/vde /mnt/pg-evidence')
 g.do('set -e; test -f /etc/pgvm-fixture; test -f /.proxy-guard-test-root; cd /mnt/pg-test; cp runtime-manifest.json /tmp/pg-final-runtime-manifest.json; cp tests/native_client_fixture.py /tmp/pg_latest_fixture.py; cp tests/heartbeat_network_fixture.py /tmp/; umask 077; echo \'{"password":""}\' > /tmp/pg-latest-login.json; cp /tmp/pg-latest-login.json /tmp/pg-browser21-login.json; cat /etc/openwrt_release; uname -r; cat /proc/sys/kernel/random/boot_id; df -h /; ip route; ip -6 route; cat /proc/uptime','identity.txt')
def capture(g):
 g.do('cd /mnt/pg-evidence && mountpoint -q . 2>/dev/null || grep -q " /mnt/pg-evidence " /proc/mounts || exit 2; for f in /tmp/pg-*.json* /tmp/hb-acceptance/results.json /tmp/pg-native-* /tmp/pg-monitor-resume /tmp/pg-early-* /tmp/pg-offline-fixture/*.log /tmp/log/passwall.log /tmp/log/passwall2.log /tmp/openclash.log /tmp/pg-cold-*; do [ -e "$f" ] && cp -r "$f" .; done; mkdir -p runtime; for f in /var/run/proxy-guard/*.json*; do [ -f "$f" ] && cp "$f" runtime/; done; logread >system.log; nft list ruleset > rules.txt; cat /proc/uptime; df -h .; sync','end.txt',60)
def perform(g,test,combo,mode):
 assert test=='setup'
 step(g,'validation',r"""set -e
 mkdir -p /mnt/ports
 mount -t ext4 -o ro /dev/vdf /mnt/ports
 cd /mnt/ports
 sha256sum -c SHA256SUMS
 grep -q " /mnt/ports " /proc/mounts
 a=$(sha256sum /usr/lib/ucode/proxy_guard_observe.so|cut -d' ' -f1)
 b=$(sha256sum "$want"|cut -d' ' -f1)
 test "$a" = "$b"
 ip netns add ports12
 ip -n ports12 link set lo up
 ulimit -n 8192
 ip netns exec ports12 python3 -B -u /mnt/ports/compare.py""".replace("\n ","; ").replace('$want', 'oldscan.so' if os.environ['tag']=='v11' else os.environ.get('APPROVED_SCANNER','nextscan.so')),475)
def execute(fw,test,combo='pwx',mode='public'):
 assert fw in FW and combo in names and re.fullmatch('[a-z_0-9]+',test) and (mode in ('public','web') or test=='fast_heartbeat_snapshot' and mode in ('continuity','missing','busy','revoked','policy'))
 check((PREP/(fw+'-probe.json')).exists(),'firmware not signed off')
 role=test+('' if test in NOCLIENT else '-'+combo)+('-'+mode if test in ('client_guard','cold_prepare','fast_heartbeat_snapshot') else '')
 g=Guest(fw,role,((P(os.environ['VROOT'])/'prepared') if test in ('upgrade','standard_install','upgrade102','package_replacement') else PREP)/(fw+('-deps.qcow2' if test in ('upgrade','standard_install','package_replacement') else '-guard.qcow2')),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='sockets-followup')
 g.rec.update(test=test,combo=combo if test not in NOCLIENT else None,mode=mode)
 img=evidence(g)
 driver=P(os.environ['W'])/'opt/proto/ports12-c'/('disk'+fw[-2:]+'.raw')
 g.rec['driver_sha256']=sha(driver)
 g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={driver}'])
 if test=='udp_detail':
  addon=P(os.environ['VROOT'])/'base/udp-check.raw';data(addon);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
 if test in ('schedule_traffic','hb_bridge_filter') and fw=='ow24':
  addon=D/'feeds'/('bridge-ow24.raw' if test=='hb_bridge_filter' else 'addon-ow24.raw');data(addon);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
 try:
  if test=='schedule_traffic' and fw=='ow25':
   addon=P(os.environ['W'])/'opt/ow25-cap/cap.raw';data(addon)
   g.rec['packet_tools']=sha(addon)
   g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
  phase(g,'boot');g.boot();init(g);perform(g,test,combo,mode)
  g.rec['ok']=True
 except BaseException as e:
  g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:capture(g)
  except BaseException as e:g.rec['capture_error']=str(e)
  g.stop()
  try:export(g,img)
  except Exception as e:g.rec['export_error']=str(e)
  g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
 print(g.id,g.rec['ok'],g.rec.get('error',''))
 return g
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 g=execute(*sys.argv[1:])
 sys.exit(0 if g.rec['ok'] else 1)
