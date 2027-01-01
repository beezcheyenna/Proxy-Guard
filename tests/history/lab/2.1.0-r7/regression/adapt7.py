if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,os
r=P.cwd();w=os.environ['W'];prev=os.environ['W6'];base=P(os.environ['R6'])
for f in P().rglob('*'):
 if f.is_symlink() or f.parts[0] in ['home','tmp','packages','src','logs','report','candidate','native','out','ipk','scan'] or not f.is_file() or f.suffix not in ['','.sh','.py','.cjs','.js','.uc'] or f.name in ('adapt7.py','begin.sh','compile.sh','build.sh','scan.py'):continue
 try:s=t=f.read_text()
 except UnicodeDecodeError:continue
 s=s.replace(base.name,r.name).replace(prev,w).replace('pg210r6-','pg210r7-')
 s=s.replace('2.1.0-r6','2.1.0-r7').replace('2.1.0-6','2.1.0-7').replace('2.1.0 (r6)','2.1.0 (r7)').replace('210r6','210r7')
 s=s.replace('2.1.0-r5','2.1.0-r6').replace('2.1.0-5','2.1.0-6').replace('2.1.0 (r5)','2.1.0 (r6)').replace("os.environ['R5']","os.environ['R6']")
 s=s.replace("in 1|2|3|4|5|6) version=2.1.0","in 1|2|3|4|5|6|7) version=2.1.0")
 s=s.replace("write_text('1' if side=='prev' else '6')","write_text('1' if side=='prev' else '7')").replace("(work/'version').write_text('6')","(work/'version').write_text('7')")
 s=s.replace("write_text('5' if side=='prev' else '6')","write_text('6' if side=='prev' else '7')")
 if f.name=='route.py':
  s=s.replace("rev in ('5','6')","rev in ('6','7')").replace("rev=='5'","rev=='6'")
 if f.name=='panel.py':s=s.replace("'6'","'7'")
 if f.suffix=='.cjs':s=s.replace("process.argv[4]==='6'","process.argv[4]==='7'")
 if f.name in ('ipk.py','ipk-diff.py'):
  s=s.replace('M.PACKAGE_RELEASE = 6','M.PACKAGE_RELEASE = 7').replace('M.PACKAGE_RELEASE = 5','M.PACKAGE_RELEASE = 6')
 if f.name=='ipk-diff.py':
  s=s.replace('r5-r6','r6-r7').replace("'r5','r6'","'r6','r7'")
 if f.name=='isolation.py':s=s.replace("inst['release']==6","inst['release']==7")
 if f.name in ('details.py','final-overview.py','archive-validation.sh'):s=s.replace('r6-interval','r7-interval').replace('summary-r6','summary-r7').replace("'r6':stats","'r7':stats")
 if f.name=='report6.py':
  s=s.replace("'ebb4a7b3fa6d6b7016d9fbe164999428bf0f6f80a45debfa4bfcde636c213cac'","read(P('candidate/result.json'))['sha256']")
 s=s.replace('8fa64fa3e44b644eaf585f3790c19500daca876917953e0440909d4a8b1470a4','ebb4a7b3fa6d6b7016d9fbe164999428bf0f6f80a45debfa4bfcde636c213cac')
 if f.name in ['first.sh','second.sh'] and f.parent.name=='comparison':
  s=re.sub(r"([ab])([56]) ([56]) ",lambda m:m[1]+str(int(m[2])+1)+' '+str(int(m[3])+1)+' ',s)
 if f.name=='review.sh':s=s.replace('for rev in 5 6','for rev in 6 7')
 if f.name=='extras.sh':s=s.replace('up5is','up6is').replace('up5ow','up6ow').replace('steady6','steady7').replace('steady5','steady6').replace('tun6','tun7').replace('tun5','tun6')
 if s!=t:f.write_text(s)
 if f.suffix=='.py':compile(s,str(f),'exec')

