if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
fw=sys.argv[1]
assert fw in ['ow24','ow25']
g=Guest(fw,'ucodeio',PREP/(fw+'-guard.qcow2'),media(fw))
try:
 g.boot();mounts(g)
 code=r"""import { open, writefile, error } from 'fs';
 for(let name in ['/dev/null','/dev/full','/tmp/pg-check-write']) {
  let f=open(name,'w');
  let w=f.write('mem\n'),flush=f.flush(),err=error(),cl=f.close();
  let wf=writefile(name,'mem\n'),err2=error();
  print(sprintf('%J\n',{p:name,write:w,flush:flush,close:cl,err:err,wf:wf,err2:err2}));
 }"""
 g.do('set -e;test -f /.proxy-guard-test-root;test -f /etc/pgvm-fixture; ucode -e '+shlex.quote(" ".join(code.splitlines())),'write-check.txt')
 g.do('set -e; test -f /etc/pgvm-fixture; cat /etc/rc.common; cat /etc/openwrt_release; /etc/init.d/proxy-guard help || true','rc.txt')
 g.rec['ok']=True
finally:
 g.stop()
 save(g.ev/'manifest.json',g.rec)
assert g.rec['ok'] and g.rec.get('stopped') and g.rec.get('powered_off')
print((g.ev/'write-check.txt').read_text()[-530:])
