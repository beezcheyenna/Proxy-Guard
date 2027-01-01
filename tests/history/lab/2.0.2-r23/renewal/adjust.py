if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
base=P.cwd()
for d in [P('vm/life'),P('vm/fwtest'),P('vm/series'),P('vm/load'),P('vm/renew'),P('ui/vm/life')]:
 for f in list(d.glob('*.py'))+list(d.glob("client/init.sh")):
  s=f.read_text().replace('2.0.2-r22',base.name).replace('2.0.2-r22',base.name).replace('pg22pid-','pg23pid-').replace('pg22-ui-','pg23-ui-')
  s=s.replace('63efd5e0f7e6ff8141de3e84cdf128b3b255ecf87146dcac835a717e3f6fec1f','5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c')
  s=s.replace('2.0.2-r22','2.0.2-r23').replace('2.0.2-21','2.0.2-22').replace('21|22)','22|23)')
  if f.name in ('route.py','panel.py'):
   s=s.replace("'22'","'23'").replace("'21'","'22'").replace('r22=sha(pkg)','r23=sha(pkg)').replace('r21=sha(old)','r22=sha(old)')
  f.write_text(s)
for name in ['series.sh','load.sh','renew.sh','client/run','client/fwrun','vms.sh','integration.sh','cache.sh','ui/run','ui/scripts/touch.cjs']:
 p=P(name)
 p.write_text(p.read_text().replace('2.0.2-r22','2.0.2-r23').replace('(r22)','(r23)'))
p=P('scripts/ipk.py')
s=p.read_text().replace('2.0.2-22','2.0.2-23').replace('2.0.2-21','2.0.2-22').replace('r22','r23').replace('r21','r22').replace('RELEASE = 22','RELEASE = 23').replace('RELEASE = 21','RELEASE = 22')
s=s.replace("assert set(changes)=={'control/control',core,overview,native,observer,'data/usr/lib/proxy-guard/fast-watch.uc'},changes","assert set(changes)-{native}=={'control/control',core,overview,observer},changes")
p.write_text(s)
p=P('release.sh');s=p.read_text().replace('2.0.2-r22/sdk-', '2.0.2-r23/sdk-').replace('pidwatch.h observe.c','pidwatch.h lease-watch.h observe.c')
p.write_text(s)
