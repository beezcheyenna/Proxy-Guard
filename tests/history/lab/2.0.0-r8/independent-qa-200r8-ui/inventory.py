if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import subprocess as sp,json,sys,hashlib,os
from pathlib import Path as P
sys.path.insert(0,'scripts/base')
import runner as R
inputs=set()
for f in R.FW:
 inputs.update(R.chain(R.base(f)))
 inputs.add((R.LAB/'newlab' if f in ['im24','is25'] else R.ROOT/'projects/proxy-guard-lab')/'feeds'/('deps-'+f+'.raw'))
 inputs.add(R.LAB/'media'/('mods-'+f+'.raw'))
inputs.update([R.LAB/'media'/n for n in ['clients-ipk.raw','clients-apk.raw','service.raw']])
inputs.update([R.BROWSER/n for n in ['browser.raw','browser-runtime.raw','ubuntu-browser.qcow2']])
for p in sorted(inputs):
 print(R.sha(p),p,p.stat().st_size,oct(p.stat().st_mode & 511),flush=True)
