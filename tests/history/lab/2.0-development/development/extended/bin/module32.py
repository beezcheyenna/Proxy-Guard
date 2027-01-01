if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw=sys.argv[1]
g=Guest(fw,'mixModules',PREP/(fw+'-guard.qcow2'),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=3,mem=1300,bucket='runs')
img=evidence(g)
try:
 g.boot();init(g)
 step(g,'modules','set -e; export PG_SOURCE=/mnt/pg-test; sh native_modules.sh; for script in client_adapters_test.uc passwall_runtime_profile_test.uc passwall_proof_test.uc passwall_redirect_test.uc passwall_verdict_test.uc passwall2_verdict_test.uc passwall_lock_test.uc; do echo "$script"; ucode "$script"; done',490)
 g.do("cd /www/luci-static/resources && if test -s cbi.js; then cp cbi.js /mnt/pg-evidence; else gzip -dc cbi.js.gz > /mnt/pg-evidence/cbi.js; fi;sync")
 g.rec['ok']=True
finally:
 g.stop();export(g,img)
assert g.rec['ok'] and g.rec['powered_off'] and g.rec['status']==0
f=g.ev/'evidence/cbi.js';assert f.stat().st_size>1000
env=dict(os.environ,PG_LUCI_CBI=str(f),PG_SOURCE=str(P(os.environ['W'])/'src'))
with (g.ev/'luci.log').open('xb')as target:
 run('node','src/tests/i18n_test.js',env=env,stdout=target,stderr=sp.STDOUT)
print('PASS LuCI i18n and modules',fw,g.id)
