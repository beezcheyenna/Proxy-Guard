if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
r=P.cwd();o=P(os.environ['R5']);w=os.environ['W'];old=os.environ['W5']
for f in P('.').rglob('*'):
 if f.parts[0] in ['src','scratch','logs','packages','out','candidate','native','scan','tmp','home','report'] or f.is_symlink() or not f.is_file() or f.suffix not in ['','.sh','.py','.cjs','.js','.uc'] or f.name in ('adapt6.py','scan.py'):continue
 try:s=t=f.read_text()
 except UnicodeDecodeError:continue
 s=s.replace(o.name,r.name).replace(old,w).replace('pg210r5-','pg210r6-')
 s=s.replace('2.1.0-r5','2.1.0-r6').replace('2.1.0-5','2.1.0-6').replace('2.1.0 (r5)','2.1.0 (r6)').replace('210r5','210r6')
 s=s.replace("write_text('1' if side=='prev' else '5')","write_text('1' if side=='prev' else '6')").replace("(work/'version').write_text('5')","(work/'version').write_text('6')").replace("in 1|2|3|4|5) version=2.1.0","in 1|2|3|4|5|6) version=2.1.0")
 if f.name=='panel.py':s=s.replace("'5'","'6'")
 if f.suffix=='.cjs':s=s.replace("process.argv[4]==='5'","process.argv[4]==='6'")
 if f.name=='ipk.py':s=s.replace('M.PACKAGE_RELEASE = 5','M.PACKAGE_RELEASE = 6')
 if f.name=='isolation.py':s=s.replace("inst['release']==5","inst['release']==6")
 if f.name in ('details.py','final-overview.py','archive-validation.sh'):s=s.replace('r5-interval','r6-interval').replace('summary-r5','summary-r6').replace("'r5':stats","'r6':stats")
 if f.name=='update5.py':s=s.replace("['R4']","['R5']").replace('2.1.0-r4','2.1.0-r5').replace('2.1.0-4','2.1.0-5')
 if 'disk_usage(' in s:s=s.replace('free<10*2**30','free<9*2**30')
 if s!=t:f.write_text(s)
 if f.suffix=='.py':compile(s,str(f),'exec')
