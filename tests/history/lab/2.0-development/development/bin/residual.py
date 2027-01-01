if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import base64
fw=sys.argv[1];repro=sys.argv[2]=='repro'
g=Guest(fw,'residual',PREP/(fw+'-guard.qcow2'),media(fw),bucket='runs')
try:
 g.boot();mounts(g);g.do('set -e; sh /mnt/pg-test/verify.sh; ubus -t 5 call proxy_guard status |grep enforcement','initial.log')
 cmd='sh /mnt/pg-test/tests/native_residual.sh' if not repro else "echo "+base64.b64encode((P(os.environ['W'])/'opt/proto/residual.sh').read_bytes()).decode()+" | base64 -d | sh"
 lines=g.do(cmd,'residual.log',180)
 print(lines)
 for key,state in [('clean','off'),('path','off' if repro else 'unverified'),('update','unverified'),('both','unverified'),('recovered','off')]:assert re.search('^'+key+' '+state+' ',lines,re.M),key
 assert 'PASS cleanup' in lines
 g.rec['ok']=True
finally:g.stop()
print(g.id,g.rec['ok']);assert g.rec['ok'] and g.rec['powered_off'] and g.rec['status']==0
