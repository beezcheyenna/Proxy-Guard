if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,os
r=P.cwd()
prev=P(os.environ['PREV'])
area=r/'ui'
for f in ('logs','vm/runs','vm/staging','vm/logs'):(area/f).mkdir(exist_ok=True,parents=True)
for dr in ('scripts','vm/life'):shutil.copytree(prev/'ui'/dr,area/dr,dirs_exist_ok=True)
for s in ('check','touch','live'):
 p=area/'scripts'/(s+'.cjs')
 x=p.read_text().replace('2.0.2 (r23)','2.1.0 (r1)').replace("'2.0.2 (r'+process.argv[4]+')'","(process.argv[4]==='1'?'2.1.0 (r1)':'2.0.2 (r23)')")
 p.write_text(x)
for f in ('runtime','vmguard','panel'):
 p=area/'vm/life'/(f+'.py')
 x=p.read_text().replace(prev.name,r.name).replace("pg23-ui-","pg210-ui-").replace("pg23ui-","pg210ui-").replace("2.0.2-r23","2.1.0-r1")
 x=x.replace("5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c","cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec")
 x=x.replace("r22=sha(old),r23=sha(pkg)","r23=sha(old),candidate=sha(pkg)")
 x=x.replace("Version: 2.0.2-'+rev+","Version: '+('2.1.0-' if rev=='1' else '2.0.2-')+rev+")
 x=x.replace("'23'","'1'").replace("'22'","'23'")
 if f=='runtime':
  ram=P((r/'logs/work').read_text().strip())/'ui'
  ram.mkdir(exist_ok=True)
  x=x.replace('self.tmp=case.tmp/fw;', 'self.tmp=case.ram/fw;').replace("self.tmp=Q/'staging'/token","self.tmp=Q/'staging'/token\n  self.ram=P('"+str(ram)+"')/token")
  x=x.replace('self.path.mkdir();self.tmp.mkdir()','self.path.mkdir();self.tmp.mkdir();self.ram.mkdir()')
  x=x.replace('else:shutil.rmtree(self.tmp)','else:shutil.rmtree(self.tmp);shutil.rmtree(self.ram)')
 if f=='vmguard':x=x.replace("(Q/'logs/start.lock')","(Q.parent.parent/'vm/logs/start.lock')")
 compile(x,str(p),'exec');p.write_text(x)
(area/'run').write_text((prev/'ui/run').read_text().replace('2.0.2-r23','2.1.0-r1'))

