if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,shutil,hashlib
root=P.cwd()
prev=P(os.environ['PREV']); orig=P(os.environ['INITIAL'])
q=root/'vm'
ram=P((root/'logs/work').read_text().strip())/'machine'
assert ram.parent.is_dir() and ram.is_relative_to('/tmp')
ram.mkdir(exist_ok=True)
for path in ('vm/staging','vm/logs','vm/runs','client/runs','pw27/runs','renew/runs','series/runs','synced/runs','load/runs','renew/logs','synced/logs','pw27/logs'):
 (root/path).mkdir(exist_ok=True,parents=True)
for f in ('fixtures','tlsrunner'):
 if not (root/f).exists():(root/f).symlink_to(prev/f)
shutil.copy2(prev/'scratch/qa.nft',root/'scratch/qa.nft')
shutil.copytree(prev/'scripts',root/'scripts',dirs_exist_ok=True)
shutil.copytree(prev/'candidate',q/'prev',dirs_exist_ok=True)
assert hashlib.sha256(next((q/'prev').glob('*.ipk')).read_bytes()).hexdigest()=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
shutil.copytree(orig/'packages',root/'packages',dirs_exist_ok=True)
for lab in ('life','series','load','renew','synced','fwtest'):
 work=q/lab
 shutil.copytree(prev/'vm'/lab,work,dirs_exist_ok=True)
 for f in list(work.glob('*.py'))+[work/'client/init.sh']:
  s=f.read_text().replace(prev.name,root.name).replace("pg23pid-","pg210r1-")
  s=s.replace("VER in ('2.0.2-r3',","VER in ('2.1.0-r1',")
  s=s.replace("version,rev='2.0.2',","version,rev=m['pkg'].split('-')[0],")
  s=s.replace('5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c','cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec').replace('2.0.2-22','2.0.2-23')
  s=s.replace("'22' if side=='prev' else '23'","'23' if side=='prev' else '1'")
  if f.name=='init.sh':
   s=s.replace('22|23) :;;','1) version=2.1.0;; 23) version=2.0.2;;')
   s=s.replace('-2.0.2-r"','-$version-r"').replace(r'2\.0\.2-r?$v',r'$version-r?$v')
  if f.name=='runtime.py':
   s=s.replace("self.tmp=case.tmp/fw;","self.tmp=case.ram/fw;")
   s=s.replace("self.tmp=Q/'staging'/token","self.tmp=Q/'staging'/token\n  self.ram=P('"+str(ram)+"')/token")
   s=s.replace('self.path.mkdir();self.tmp.mkdir()','self.path.mkdir();self.tmp.mkdir();self.ram.mkdir()')
   s=s.replace('else:shutil.rmtree(self.tmp)','else:shutil.rmtree(self.tmp);shutil.rmtree(self.ram)')
   s=s.replace('if shutil.disk_usage(Q).free<10*2**30+205*2**20:',"if shutil.disk_usage(Q).free<10*2**30+205*2**20 or shutil.disk_usage('/tmp').free<3*2**30:")
   assert 'self.tmp=case.ram/fw' in s and 'self.ram.mkdir()'in s
  f.write_text(s)
for f in ('regression_jobs.py','renew.sh','aligned2.sh'):
 s=(prev/f).read_text().replace('2.0.2-r23','2.1.0-r1').replace('2.0.2-r22','2.0.2-r23')
 (root/f).write_text(s)
print('Harness prepared',ram)

