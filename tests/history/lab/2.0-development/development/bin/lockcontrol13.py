if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import gzip,base64
fw=sys.argv[1]
assert fw in ('ow24','ow25','im24','im25','is24','is25')
g=Guest(fw,'lockcontrol',PREP/(fw+'-guard.qcow2'),media(fw),bucket='lock-control')
def push(name,dest):
 p=P(os.environ['W'])/'opt/proto'/name
 payload=base64.b64encode(gzip.compress(p.read_bytes())).decode()
 g.rec[name]=sha(p)
 g.do('set -e;echo '+payload+'|base64 -d|gzip -d >'+dest+";echo '"+sha(p)+'  '+dest+"' |sha256sum -c -",'input-'+name,60)
try:
 g.boot();mounts(g)
 g.do('set -e;for i in $(seq 1 45);do [ -s /var/run/proxy-guard/worker-health.json ] && [ -s /var/run/proxy-guard/heartbeat-health.json ] && break;sleep 1;done;sh /mnt/pg-test/verify.sh; /etc/init.d/proxy-guard stop;test -z "$(ip route show default)";test -z "$(ip -6 route show default)"','installed.log',130)
 push('permit-rollback13.sh','/tmp/permit-old.sh')
 push('permit-control13.py','/tmp/lock.py')
 orig=P(os.environ['W'])/'build/src-v12/tests/native_permit.sh'
 g.rec['before_sha256']=sha(orig)
 g.rec['current_sha256']=sha(P(os.environ['W'])/'src/tests/native_permit.sh')
 g.do("set -e;echo '"+g.rec["current_sha256"]+"  /mnt/pg-test/tests/native_permit.sh'|sha256sum -c -",'control-check.log')
 logged(g,'python3 -Bu /tmp/lock.py','proof.log',145)
 g.rec['ok']=True
finally:g.stop()
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
print('PASS',fw,g.id)
