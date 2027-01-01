if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import base64,gzip,shlex
w=P(os.environ['W']);assert w.name=='clean17'
ref=w.parent/'other17'
test=w/'src/tests/native_package_replacement.py'
assert sha(test)=='28a71f0d4b133ada6f220fd3e5e143c1e2a8f23099172022a39e4e8c902bcc32'
for fw in ('im25','ow25','is25'):
 old=ref/'vm/v14/prepared'/(fw+'-guard.qcow2')
 meta=json.loads((ref/'vm/v14/prepared'/(fw+'-guard.json')).read_bytes())
 assert sha(old)==meta['sha256']
 media_old=[(ref/'vm/base/driver-25-v14.raw').resolve(),D/'feeds'/('deps-'+fw+'.raw')]
 g=Guest(fw,'before-upgrade-lock',old,media_old,cpu=2,mem=1152,bucket='busy-control')
 g.rec.update(controller_sha256=sha(P(__file__)),tester_sha256=sha(test),earlier_media=sha(media_old[0]),earlier_image=sha(old))
 try:
  g.boot();g.inventory();mounts(g,"mount -t tmpfs -o size=4m tmpfs /mnt/pg-evidence")
  payload=base64.b64encode(gzip.compress(test.read_bytes())).decode()
  g.do('set -e; echo '+payload+' |base64 -d|gzip -d >/tmp/shared-trial.py;echo "'+sha(test)+'  /tmp/shared-trial.py" |sha256sum -c -; sha256sum /mnt/pg-test/*_x86_64.apk','input.log')
  pk,=(ref/'artifacts/v14/gnu17-set').glob('*_x86_64.apk')
  assert sha(pk)in(g.ev/'input.log').read_text()
  g.rec['package']=sha(pk)
  status,res=g.cmd("cd /mnt/pg-test/tests && PYTHONPATH=/mnt/pg-test/tests python3 -Bu /tmp/shared-trial.py --pending-reinstall busy",320)
  (g.ev/'result.log').write_text(res+'\n')
  g.rec.update(test_rc=status)
  log=g.do('cat /mnt/pg-evidence/trial-installer.txt','installer.log')
  traces=g.do('logread |tail -n145','system.log')
  assert status==1 and 'busy pre-upgrade' in res or 'force-reinstall respects' in res
  assert status==1 and 'pre-upgrade: exited with error 1' in log and '插件正在执行其他操作'in traces
  g.rec.update(ok=True)
 finally:g.stop()
 assert g.rec['powered_off']and g.rec['ok']and not g.rec['status']
 run('qemu-img','check','-q',g.disk)
 print(g.id,'prior busy failure reproduced',flush=True)
