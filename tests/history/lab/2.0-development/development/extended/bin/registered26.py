if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import base64,gzip
fw=sys.argv[1]
assert P.cwd().name=='verified17' and fw in FW
script=P('bin/rawGuest26.py').read_bytes()
compile(script,'guest','exec')
base=PREP/(fw+'-guard.qcow2')
g=Guest(fw,'registered-api',base,cpu=2,mem=1280,bucket='registered-api')
img=evidence(g)
try:
 g.rec.update(base_sha256=sha(base),workload=hashlib.sha256(script).hexdigest())
 g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)";test -e /etc/pgvm-fixture; mkdir -p /mnt/pg-evidence;mount -t ext4 /dev/vdb /mnt/pg-evidence;cat /etc/openwrt_release;uname -r;cat /proc/uptime','identity.log',60)
 packed=base64.b64encode(gzip.compress(script)).decode()
 g.do('set -e; echo '+packed+'|base64 -d|gzip -d >/tmp/registered26.py;echo "'+g.rec['workload']+'  /tmp/registered26.py"|sha256sum -c -','codecheck.log')
 rc,r=g.cmd('python3 -Bu /tmp/registered26.py',300)
 (g.ev/'check.log').write_text(r)
 g.rec['test_rc']=rc;g.rec['ok']=not rc and 'PASS registered names' in r
 g.do('set -e;sync;umount /mnt/pg-evidence','end.log',65)
finally:
 g.stop()
 try:export(g,img)
 except BaseException as x:g.rec['export_error']=str(x)
 save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec.get('ok'),g.rec.get('powered_off'))
assert g.rec['powered_off']and g.rec['status']==0 and not g.rec.get('export_error')and g.rec['ok']
