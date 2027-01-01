if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
r=P.cwd();o=P(os.environ['R3'])
w=P('logs/work').read_text().strip();p=(o/'logs/work').read_text().strip()
files=[f for d in ['vm','ui','scripts'] for f in P(d).rglob('*') if f.is_file() and not f.is_symlink() and f.suffix in ('.py','.sh','.cjs','')]
files.extend(f for f in P('.').glob('*.py') if f.name not in ('migrate_lab.py','adapt.py','scan.py'))
files.extend([P('panels.sh'),P('verify-package.sh'),P('archive-validation.sh')])
for f in files:
 try:s=t=f.read_text()
 except UnicodeDecodeError:continue
 s=s.replace(o.name,r.name).replace(p,w).replace("pg210r3-","pg210r4-")
 s=s.replace('2.1.0-r3','2.1.0-r4').replace('2.1.0-3','2.1.0-4').replace('2.1.0 (r3)','2.1.0 (r4)').replace('210r3','210r4')
 s=s.replace("write_text('1' if side=='prev' else '3')","write_text('1' if side=='prev' else '4')").replace("(work/'version').write_text('3')","(work/'version').write_text('4')").replace("in 1|2|3) version=2.1.0","in 1|2|3|4) version=2.1.0")
 if f.name=='panel.py':s=s.replace("'3'","'4'")
 if f.suffix=='.cjs':s=s.replace("process.argv[4]==='3'","process.argv[4]==='4'")
 if f.name=='ipk.py':s=s.replace('M.PACKAGE_RELEASE = 3','M.PACKAGE_RELEASE = 4').replace("('http-api.lua',","('extension-main.lua','http-api.lua',")
 if f.name=='isolation.py':s=s.replace("inst['release']==3","inst['release']==4")
 if f.name=='recovery.py':s=s.replace("not r['stage'].endswith(('stop','start'))","(r['stage']=='on-restart' or r['stage'].removeprefix('restart-').isdigit())")
 if f.name=='details.py':s=s.replace('r3-interval','r4-interval').replace("(P(os.environ['R2']),'2.1.0-r2'),","")
 if f.name=='archive-validation.sh':s=s.replace(',recheck-lock.log','').replace('boundary,rerun-locked,','boundary,')
 if f==P('suite.py'):
  s=s.replace("side,k+'/route '","side,('fwproof' if k=='contention' else k)+'/route '")
  s=s.replace("first=['is24-pwxr-ss',","for n in range(3):job('ss-traced-'+str(n),'traced/route is24 pwxr candidate ss 12')\njob('blocktime','blocktime/route is24 pwxr candidate ss 12')\nfirst=['is24-pwxr-ss',")
  s=s.replace('assert set(first)',"first+=['blocktime','ss-traced-0','ss-traced-1','ss-traced-2','extended0','extended1','strict270','strict271']\nassert set(first)")
 if s!=t:f.write_text(s)
 if f.suffix=='.py':compile(s,str(f),'exec')
