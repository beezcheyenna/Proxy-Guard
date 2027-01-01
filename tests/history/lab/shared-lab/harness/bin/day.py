if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
def day(path):
 lock=(V/'run'/'soak.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 fw='ow24'
 assert (PREP/'ow24-probe.json').exists()
 g=Guest(fw,'day',PREP/'ow24-guard.qcow2',media(fw)+[(D/'clients/client-stage-ipk.raw')],cpu=3,mem=1536,bucket='soak')
 img=evidence(g)
 data(path);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={path}'])
 g.rec.update(duration=86400,driver=sha(path),runner=os.getpid(),test='24h',isolated=True)
 try:
  phase(g,'boot');g.boot();init(g)
  step(g,'integrity','sh /mnt/pg-test/verify.sh',100)
  client_install(g,'pwx')
  step(g,'guard','set -e; mkdir -p /mnt/soak; mount -t ext4 -o ro /dev/vdf /mnt/soak; python3 -B -u native_log_recovery_setup.py passwall /mnt/pg-evidence/bootstrap',200)
  step(g,'soak','python3 -B -u /mnt/soak/day.py',89200);g.rec['ok']=True
 except BaseException as e:
  g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:capture(g)
  except BaseException as e:g.rec['capture_error']=str(e)
  g.stop();export(g,img);g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
 return g.rec['ok']
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 sys.exit(0 if day(P(sys.argv[1])) else 1)
