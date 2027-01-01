if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re
base=P('vm/prev/SHA256SUMS').read_text().split()[0]
for f in [*P('vm').glob('*/*.py'),*P('vm').glob('*/client/measure.py'),*P('vm').glob('*/client/init.sh'),*P('.').glob('*.sh'),P('client/run'),P('client/fwrun'),P("scripts/ipk.py")]:
 s=f.read_text()
 s=s.replace('2.0.2-r21',P.cwd().name).replace('pg21scan-','pg22pid-')
 s=s.replace('d190568575c1dc82f57fdf671337061469fda1d06604d8b2347c1fc029fcb87f',base)
 s=s.replace('2.0.2-r21','2.0.2-r22').replace('2.0.2-21','2.0.2-22').replace('2.0.2-20','2.0.2-21')
 s=s.replace("'20' if side=='prev' else '21'","'21' if side=='prev' else '22'").replace('20|21)','21|22)')
 s=s.replace('2.0.2-r20/sdk-','2.0.2-r21/sdk-')
 s=s.replace("s.get('lease_write',{}).get('result')","(s.get('lease_write') or {}).get('result')")
 if f.name=='ipk.py':
  s=s.replace('PACKAGE_RELEASE = 21','PACKAGE_RELEASE = 22').replace('PACKAGE_RELEASE = 20','PACKAGE_RELEASE = 21').replace('r21','r22').replace('r20','r21')
  s=s.replace(",'data/usr/lib/proxy-guard/fast-state.uc'","")
 f.write_text(s)

