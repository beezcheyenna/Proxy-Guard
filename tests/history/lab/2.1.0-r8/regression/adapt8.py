if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,os
r=P.cwd();w=os.environ['W'];prev=os.environ['W7'];base=P(os.environ['R7'])
for f in P().rglob('*'):
 if f.is_symlink() or f.parts[0] in ['home','tmp','packages','src','logs','report','candidate','native','out','ipk','scan'] or not f.is_file() or f.suffix not in ['','.sh','.py','.cjs','.js','.uc'] or f.name in ('adapt7.py','adapt8.py','begin.sh','compile.sh','build.sh','scan.py'):continue
 try:s=t=f.read_text()
 except UnicodeDecodeError:continue
 s=s.replace(base.name,r.name).replace(prev,w).replace('pg210r7-','pg210r8-')
 s=s.replace('2.1.0-r7','2.1.0-r8').replace('2.1.0-7','2.1.0-8').replace('2.1.0 (r7)','2.1.0 (r8)').replace('210r7','210r8')
 s=s.replace('2.1.0-r6','2.1.0-r7').replace('2.1.0-6','2.1.0-7').replace('2.1.0 (r6)','2.1.0 (r7)').replace("os.environ['R6']","os.environ['R7']")
 s=s.replace("in 1|2|3|4|5|6|7) version=2.1.0","in 1|2|3|4|5|6|7|8) version=2.1.0")
 s=s.replace("write_text('1' if side=='prev' else '7')","write_text('1' if side=='prev' else '8')").replace("(work/'version').write_text('7')","(work/'version').write_text('8')")
 s=s.replace("write_text('6' if side=='prev' else '7')","write_text('7' if side=='prev' else '8')")
 if f.name=='route.py':
  s=s.replace("rev in ('6','7')","rev in ('7','8')").replace("rev=='6'","rev=='7'")
 if f.name=='panel.py':s=s.replace("'7'","'8'")
 if f.suffix=='.cjs':s=s.replace("process.argv[4]==='7'","process.argv[4]==='8'")
 if f.name in ('ipk.py','ipk-diff.py'):
  s=s.replace('M.PACKAGE_RELEASE = 7','M.PACKAGE_RELEASE = 8').replace('M.PACKAGE_RELEASE = 6','M.PACKAGE_RELEASE = 7')
 if f.name=='ipk-diff.py':
  s=s.replace('r6-r7','r7-r8').replace("'r6','r7'","'r7','r8'")
  s=s.replace("'proxy_guard_observe.so'} and len(changes)==4","'proxy_guard_native.so','proxy-guard-core'} and len(changes)==5").replace("if k.endswith('proxy_guard_observe.so'):assert y==P('native/proxy_guard_observe.so').read_bytes()","if k.endswith(('proxy_guard_native.so','proxy-guard-core')): assert y==(P('native')/P(k).name).read_bytes()")
 if f.name=='isolation.py':s=s.replace("inst['release']==7","inst['release']==8")
 if f.name in ('details.py','final-overview.py','archive-validation.sh'):s=s.replace('r7-interval','r8-interval').replace('summary-r7','summary-r8').replace("'r7':stats","'r8':stats")
 s=s.replace('ebb4a7b3fa6d6b7016d9fbe164999428bf0f6f80a45debfa4bfcde636c213cac','dd80f7835dc2ce4c542d8c7f9c57359350bf5955b4a43ffb36f403600c521ccf')
 if (f.name in ['first.sh','second.sh'] and f.parent.name=='comparison') or f.name=='launch':
  s=re.sub(r"([abw])([67]) ([67]) ",lambda m:m[1]+str(int(m[2])+1)+' '+str(int(m[3])+1)+' ',s)
 if f.name in ['review.sh','launch7.sh']:s=s.replace('for rev in 6 7','for rev in 7 8')
 if f.name=='extras.sh':s=s.replace('up6is','up7is').replace('up6ow','up7ow').replace('steady7','steady8').replace('steady6','steady7').replace('tun7','tun8').replace('tun6','tun7')
 if s!=t:f.write_text(s)
 if f.suffix=='.py':compile(s,str(f),'exec')
