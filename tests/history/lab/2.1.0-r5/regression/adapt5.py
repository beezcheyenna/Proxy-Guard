if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os, re
r=P.cwd();o=P(os.environ['R4']);w=P('logs/work').read_text().strip();old=(o/'logs/work').read_text().strip()
files=[f for d in ['vm','ui','scripts'] for f in P(d).rglob('*') if f.is_file() and not f.is_symlink() and f.suffix in ('.py','.sh','.cjs','')]
files.extend(f for f in P('.').glob('*.py') if f.name not in ('migrate_lab.py','adapt.py','adapt5.py','scan.py'))
files.extend([P('panels.sh'),P('verify-package.sh'),P('archive-validation.sh')])
for f in files:
 try:s=t=f.read_text()
 except UnicodeDecodeError:continue
 s=s.replace(o.name,r.name).replace(old,w).replace('pg210r4-','pg210r5-')
 s=s.replace('2.1.0-r4','2.1.0-r5').replace('2.1.0-4','2.1.0-5').replace('2.1.0 (r4)','2.1.0 (r5)').replace('210r4','210r5')
 s=s.replace("write_text('1' if side=='prev' else '4')","write_text('1' if side=='prev' else '5')").replace("(work/'version').write_text('4')","(work/'version').write_text('5')").replace("in 1|2|3|4) version=2.1.0","in 1|2|3|4|5) version=2.1.0")
 if f.name=='panel.py':s=s.replace("'4'","'5'")
 if f.suffix=='.cjs':s=s.replace("process.argv[4]==='4'","process.argv[4]==='5'")
 if f.name=='ipk.py':s=s.replace('M.PACKAGE_RELEASE = 4','M.PACKAGE_RELEASE = 5').replace("('extension-main.lua',","('fast-watch.uc','extension-main.lua',")
 if f.name=='isolation.py':s=s.replace("inst['release']==4","inst['release']==5")
 if f.name in ['details.py','final-overview.py','archive-validation.sh']:s=s.replace('r4-interval','r5-interval').replace('summary-r4','summary-r5').replace("'r4':stats","'r5':stats")
 if s!=t:f.write_text(s)
 if f.suffix=='.py':compile(s,str(f),'exec')
