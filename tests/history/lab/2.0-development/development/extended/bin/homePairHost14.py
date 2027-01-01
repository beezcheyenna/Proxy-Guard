if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import case,zlib,base64,traceback
assert O==P.cwd()/'artifacts/v14' and not os.environ.get('PG_EXTRA_DRIVER') and P(os.environ['tag']).name=='v14'
f=P('bin/homePairGuest14.py')
compile(f.read_bytes(),'observer','exec')
code=base64.b64encode(zlib.compress(f.read_bytes(),9)).decode('ascii')
fw='is24'
g=Guest(fw,'pair-observe',PREP/(fw+'-guard.qcow2'),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='home24-pair')
g.rec.update(test='client_pair',combo='hpt',mode='public',observer_sha256=sha(f))
img=case.evidence(g)
step=case.step
def trace(g,name,cmd,limit=550):
 if name=='test':
  assert 'native_client_pair.py hpt homeproxy' in cmd
  step(g,'trace-setup','python3 -Bu -c '+shlex.quote("import zlib,base64;exec(zlib.decompress(base64.b64decode("+repr(code)+")))"))
  cmd='export PATH=/tmp/pg-homeproxy-compare:"$PATH"; '+cmd
 step(g,name,cmd,limit)
case.step=trace
try:
 case.phase(g,'boot');g.boot();case.init(g);case.perform(g,'client_pair','hpt','public')
 g.rec['ok']=True
except BaseException as e:
 g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
finally:
 try:case.capture(g)
 except BaseException as e:g.rec['capture_error']=str(e)
 g.stop()
 case.export(g,img)
 g.rec['phase']='finished'
 save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec['ok'])
assert g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
assert not any(g.rec.get(k) for k in ['capture_error','export_error'])
assert not g.rec.get('error') or (g.rec['failure_phase']=='test' and g.rec['test_rc']!=0)
assert (g.ev/'evidence/stop-observed.tsv').is_file()
print((g.ev/'evidence/stop-observed.tsv').read_text()[:180])
