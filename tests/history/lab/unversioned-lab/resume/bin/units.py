if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import sys
base=P(os.environ['VROOT'])/'browser'
img=V/'base'/'units.raw'
for fw in sys.argv[1:]:
 browser=fw=='browser'
 q=Guest(fw,'extraunits',base/'ubuntu-browser.qcow2'if browser else PREP/(fw+'-guard.qcow2'),([base/'browser.raw',base/'browser-runtime.raw']if browser else media(fw))+[img],cpu=2,mem=1630)
 try:
  q.boot()
  q.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/units /mnt/node; mount -t ext4 -o ro /dev/vdd /mnt/units; '+('mount -t ext4 -o ro /dev/vdb /mnt/node; mkdir -p /mnt/libraries; mount -t ext4 -o ro /dev/vdc /mnt/libraries; LD_LIBRARY_PATH=/mnt/libraries/usr/lib/x86_64-linux-gnu /mnt/node/node/bin/node --version'if browser else 'ls /usr/lib/proxy-guard/uptime.uc; lua -v; uname -r'),'identity.txt',60)
  commands={'LD_LIBRARY_PATH=/mnt/libraries/usr/lib/x86_64-linux-gnu /mnt/node/node/bin/node':('js','setup_ui ui i18n')}if browser else {'lua':('lua','core feature014 heartbeat_api native016 resource_metrics passwall_reconcile status_permit_reason passwall_runtime_binding passwall_rule_wait client_binding public_heartbeat'),'ucode':('uc','passwall_verdict passwall2_verdict passwall_proof passwall_redirect heartbeat_fast fast_state')}
  results=[]
  for cmd,(ext,tests) in commands.items():
   for name in tests.split():
    path='tests/'+name+'_test.'+ext
    code,s=q.cmd('cd /mnt/units && PG_SOURCE=/mnt/units PG_LUCI_CBI=/mnt/units/cbi.js '+cmd+' '+path,55)
    print(fw,path,code,s[-135:],flush=True);results.append(dict(file=path,status=code,output=s))
    save(q.ev/'assertions.json',results)
  q.rec['ok']=all(x['status']==0 for x in results)
 finally:q.stop()
 assert q.rec['stopped'] and q.rec['powered_off'] and q.rec['status']==0
