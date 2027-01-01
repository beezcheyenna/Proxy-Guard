if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import case,zlib,base64
assert O==P.cwd()/'artifacts/v14' and not os.environ.get('PG_EXTRA_DRIVER') and P(os.environ['tag']).name=='v14'
probe=P('bin/hpt-guest17b.py').read_bytes()
compile(probe,'controller','exec')
code=base64.b64encode(zlib.compress(probe,9)).decode('ascii')
g=Guest('im24','tundiag',PREP/'im24-guard.qcow2',media('im24')+[(D/'clients/client-stage-im24.raw').resolve()],cpu=2,mem=1280,bucket='hpt-diagnostic')
g.rec.update(test='tundiag',combo='hpt',controller_sha256=sha(P('bin/hpt-guest17b.py')))
img=case.evidence(g)
try:
 case.phase(g,'boot')
 g.boot();case.init(g)
 case.client_install(g,'hpt')
 case.step(g,'trace','python3 -Bu -c '+shlex.quote("import zlib,base64;exec(zlib.decompress(base64.b64decode("+repr(code)+")))"),710)
 g.rec['ok']=True
finally:
 g.stop()
 case.export(g,img)
 g.rec['phase']='finished'
 save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec['ok'])
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off']
