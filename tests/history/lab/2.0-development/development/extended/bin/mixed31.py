if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
def main(fw,combo,mode,runid):
 assert fw in FW and combo in ('pwsr','pwxr','pws','pwx') and mode in ('upgrade','fixed','window','baseline')
 assert runid.isalnum()
 baseline=mode in ('upgrade','baseline')
 root=P(os.environ['W'])
 base=(root.parent/'dispatch17/vm/v14/prepared' if baseline else PREP)/(fw+'-guard.qcow2')
 g=Guest(fw,'mixed'+runid+'-'+mode+'-'+combo,base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=3,mem=1536,bucket='runs')
 g.rec.update(test='mixed',combo=combo,mode=mode,runid=runid)
 img=evidence(g)
 addon=root/('build/media'+runid+'.raw')
 data(addon);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
 try:
  phase(g,'boot');g.boot();init(g)
  step(g,'clientdeps','sh /mnt/deps/install.sh client',240)
  step(g,'installPW','set -e; mkdir -p /mnt/mix; mount -t ext4 -o ro /dev/vdf /mnt/mix; cd /mnt/mix; sha256sum -c checksums; sh /mnt/mix/install31.sh '+combo+' fixture',310)
  step(g,'fixture','set -e; cp /mnt/mix/fixture31.py /tmp/pg_latest_fixture.py; python3 -B -u /tmp/pg_latest_fixture.py configure '+combo,310)
  step(g,'mixed','export PYTHONPATH=/mnt/pg-test/tests; python3 -B -u /mnt/mix/verify31.py '+mode+' '+combo,580)
  g.rec['ok']=True
 except BaseException as e:g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:capture(g)
  except BaseException as e:g.rec['capture_error']=str(e)
  g.stop()
  try:export(g,img)
  except Exception as e:g.rec['export_error']=str(e)
  g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
 print(g.id,g.rec['ok'],g.rec.get('error',''))
 return g.rec['ok'] and not g.rec.get('capture_error') and not g.rec.get('export_error')
if __name__=='__main__':sys.exit(0 if main(*sys.argv[1:]) else 1)
