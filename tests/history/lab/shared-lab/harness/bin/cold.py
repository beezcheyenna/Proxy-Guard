if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
def cold(src,kind='cold_acceptance'):
 s=O/'runs'/src
 r=json.loads((s/'manifest.json').read_text());fw=r['fw']
 check(r.get('powered_off') and r['ok'] and r['test']=='cold_prepare' and r['status']==0 and r['id']==src and (s/'evidence/reboot-required').exists(),'not prepared')
 base=V/'run'/src/'overlay.qcow2';data(base);run('qemu-img','check','-q',base);base.chmod(0o400)
 disks=media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()]
 g=Guest(fw,kind+'-'+r['combo']+'-'+r['mode'],base,disks,cpu=3,mem=1536,bucket='runs')
 g.rec.update(test=kind,combo=r['combo'],mode=r['mode'],prepared_by=src)
 img=evidence(g)
 if kind=='witness':
  observer=V/'base/observer1.raw';data(observer);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={observer}'])
 try:
  phase(g,'boot');g.boot()
  g.do('set -e; test -f /etc/pgvm-fixture; test -f /usr/share/pg-lab-boot/early.py; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -t ext4 -o ro /dev/vdb /mnt/pg-test; mount -t ext4 /dev/vde /mnt/pg-evidence; cat /proc/sys/kernel/random/boot_id; cat /proc/uptime; ip route','identity.txt')
  if kind=='witness':
   g.do('set -e; mkdir -p /mnt/observe; mount -t ext4 -o ro /dev/vdf /mnt/observe; (python3 -B /mnt/observe/watch.py </dev/null >/mnt/pg-evidence/watch.log 2>&1 &); sleep 1; test -s /mnt/pg-evidence/watch.jsonl; head -c 400 /mnt/pg-evidence/watch.jsonl','watch-start.log')
  step(g,'test','python3 -B -u native_cold_acceptance.py /mnt/pg-evidence/accept',680)
  g.rec['ok']=True
 except BaseException as e:
  g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:capture(g)
  except Exception as e:g.rec['capture_error']=str(e)
  g.stop();export(g,img);g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
 return g
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 g=cold(*sys.argv[1:]);sys.exit(0 if g.rec['ok'] else 1)
