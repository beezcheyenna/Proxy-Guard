if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
PREP=V/'prepared'
PREP.mkdir(exist_ok=True)
def media(fw):return [(V/'base'/('driver-'+fw[-2:]+os.environ.get('PG_EXTRA_DRIVER','')+'.raw')).resolve(),D/'feeds'/('deps-'+fw+'.raw')]
def mounts(g,extras=''):
 g.do('set -e; test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/deps /mnt/pg-evidence /mnt/pg-clients; mount -t ext4 -o ro /dev/vdb /mnt/pg-test; mount -t ext4 -o ro /dev/vdc /mnt/deps; '+(extras or ':'))
def logged(g,cmd,file,timeout):
 rc,s=g.cmd(cmd+' >/tmp/pglab-'+file+' 2>&1; r=$?; tail -n 28 /tmp/pglab-'+file+'; exit $r',timeout)
 (g.ev/file).write_text(s+'\n')
 print(s[-430:])
 if rc:
  g.do('cat /tmp/pglab-'+file+'; df -h /; ls -l /etc/init.d/proxy-guard; uci -q get proxy_guard.main.enabled; logread | tail -35; true','full-'+file)
  raise RuntimeError('rc '+str(rc)+' '+file+' '+s[-300:])
def stage(fw,action):
 raw=V/'base'/(fw+('.raw' if fw.startswith('is') else '-room.raw'))
 base={'deps':raw,'guard':P(os.environ['VROOT'])/'prepared'/(fw+'-deps.qcow2'),'probe':PREP/(fw+'-guard.qcow2')}[action]
 dest=PREP/(fw+'-'+action+'.qcow2')
 if action!='probe' and dest.exists():
  print('Keeping',dest);return
 g=Guest(fw,action,base,media(fw))
 try:
  g.boot();g.inventory();mounts(g)
  if action=='deps':
   g.do('echo isolated >/etc/pgvm-fixture; echo isolated >/.proxy-guard-test-root')
   logged(g,'sh /mnt/deps/install.sh','deps.log',430)
   g.do('set -e; python3 -B -c "import ssl, http.server"; df -h /; ip -V','env-check.log')
  elif action=='guard':logged(g,'sh /mnt/pg-test/install.sh','guard.log',200)
  else:
   logged(g,'sh /mnt/pg-test/verify.sh','probe.log',120)
   logged(g,'set -e; mkdir -p /tmp/time-test; cd /tmp/time-test; cp /usr/lib/proxy-guard/fast-state.uc /usr/lib/proxy-guard/uptime.uc .; cp /mnt/pg-test/tests/fast_state_test.uc /mnt/pg-test/tests/heartbeat_fast_test.uc .; ucode fast_state_test.uc; ucode heartbeat_fast_test.uc; ucode -c -o /tmp/the-watch.uc /usr/lib/proxy-guard/fast-watch.uc; ucode -c -o /tmp/the-sync.uc /usr/lib/proxy-guard/passwall-path-sync.uc', 'time-units.log',95)
   g.do('set -e; ubus -t 8 list proxy_guard | grep -x proxy_guard; ubus -t 10 call proxy_guard status','status.json',25)
   g.do('ubus call session login \'{"username":"root","password":""}\' | grep -q ubus_rpc_session && echo Session-OK || echo Session-needs-password','session.txt')
  g.do('sync; df -h /; umount /mnt/deps; umount /mnt/pg-test','done.log',60)
  g.rec['ok']=True
 except BaseException as e:g.rec['error']=str(e);raise
 finally:g.stop()
 check(g.rec.get('powered_off') and g.rec['status']==0,'unsafe shutdown')
 run('qemu-img','check','-q',g.disk)
 if action!='probe':
  g.disk.chmod(0o400);os.link(g.disk,dest);g.disk.unlink()
  g.rec.update(prepared=str(dest),sha256=sha(dest));save(dest.with_suffix('.json'),g.rec);save(g.ev/'manifest.json',g.rec)
 else:
  save(PREP/(fw+'-probe.json'),g.rec)
 print(g.id,'OK',flush=True)
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 assert sys.argv[1] in FW
 for action in sys.argv[2:] or ['deps','guard','probe']:stage(sys.argv[1],action)
