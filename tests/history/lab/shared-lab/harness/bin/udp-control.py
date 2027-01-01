if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import base64
fw,combo='is25',sys.argv[1]
assert combo in ('p2s','pwsr')
g=Guest(fw,'udp-control-'+combo,PREP/(fw+'-guard.qcow2'),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='controls')
img=evidence(g)
try:
 phase(g,'boot');g.boot();init(g)
 client_install(g,combo)
 for fname in ('watch.py','check.lua','start.sh'):
  payload=base64.b64encode((D/'timing/udp-watch'/fname).read_bytes()).decode()
  g.do('echo '+payload+' | base64 -d >/mnt/pg-evidence/'+fname)
 step(g,'control','sh -x /mnt/pg-evidence/start.sh',435)
 g.rec['ok']=True
except BaseException as e:
 g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
finally:
 try:capture(g)
 except BaseException as e:g.rec['capture_error']=str(e)
 g.stop()
 try:export(g,img)
 except Exception as e:g.rec['export_error']=str(e)
 g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec['ok'],g.rec.get('error',''))
