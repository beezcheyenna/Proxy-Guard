if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
root=P(os.environ['VROOT'])/'browser';img=V/'base'/'contract.raw'
q=Guest('browser','contracts',root/'ubuntu-browser.qcow2',[root/'browser.raw',root/'browser-runtime.raw',img],cpu=2,mem=1930)
try:
 q.boot()
 q.do("set -e; test -z \"$(ip -4 route show default)\"; test -z \"$(ip -6 route show default)\"; mkdir -p /mnt/pg-contract; mount -o ro /dev/vdd /mnt/pg-contract; uname -r; python3 --version","identity.txt",48)
 rc,s=q.cmd('sh /mnt/pg-contract/test.sh',180)
 (q.ev/'contracts.log').write_text(s)
 print(s[-1350:])
 q.rec['ok']=rc==0
finally:
 q.stop()
assert q.rec['ok'] and q.rec['stopped'] and q.rec['powered_off'] and q.rec['status']==0
