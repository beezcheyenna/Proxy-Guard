if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys
d=P('scripts')/sys.argv[1]/'ui'
s=P('scripts/base/ui/check.cjs').read_text()
s=s.replace("async function run(){", (d/'measure.cjs').read_text()+"\nasync function run(){if(scene==='ui-grid')return grid();")
s=s.replace("await sleep(2200)", "await sleep(1650)")
s=s.replace("if(expected!==undefined)", "if(id.startsWith('geometry.')||id==='driver-error'||id.startsWith('action.lang'))console.log('step',id,new Date().toISOString());if(expected!==undefined)")
(d/'check.cjs').write_text(s)
