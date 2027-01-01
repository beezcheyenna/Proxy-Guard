if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw=sys.argv[1]
g=Guest(fw,'lucisource',PREP/(fw+'-guard.qcow2'),media(fw),cpu=2,mem=1024,bucket='runs')
img=evidence(g)
try:
 g.boot()
 mounts(g,'mount -t ext4 /dev/vdd /mnt/pg-evidence')
 print(g.do('set -eu; sh /mnt/pg-test/verify.sh; cd /www/luci-static/resources; ls -l cbi*; if test -s cbi.js;then cp cbi.js /mnt/pg-evidence/;else gzip -dc cbi.js.gz > /mnt/pg-evidence/cbi.js;fi; sha256sum /mnt/pg-evidence/cbi.js;sync','source.log'))
 g.rec['ok']=True
finally:
 g.stop();export(g,img)
assert g.rec['ok'] and g.rec['status']==0 and g.rec['powered_off']
f=g.ev/'evidence/cbi.js';assert sha(f) in (g.ev/'source.log').read_text()
dst=O/'unit';assert dst.exists()
env=dict(os.environ,PG_LUCI_CBI=str(f),PG_SOURCE=str(P(os.environ['W'])/'src'))
with (dst/(fw+'-luci.log')).open('xb')as target:
 run('node','src/tests/i18n_test.js',env=env,stdout=target,stderr=sp.STDOUT)
print('PASS LuCI i18n',fw,g.id)
