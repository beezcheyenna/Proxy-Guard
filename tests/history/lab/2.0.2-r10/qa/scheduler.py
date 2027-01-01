if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import os,sys,time,subprocess as sp,json,fcntl,concurrent.futures as cf
from pathlib import Path as P
os.environ.update(PGVER='r10',CAP7='8')
old=P((_lab_root + '/projects/2.0.2-r9'))
def items(key):return json.loads((old/('logs/'+key+'.json')).read_text())
def single(code,*args):return [code,'python3','-Bu','vm/'+args[0]+'/runner.py','ow24','pwxr',*args[1:]]
def via(code,client,scene,*other):return [code,'bash','one',code,'ow24',client,scene,*other]
def restart(code):return via('recheck-restart-'+code,'p2x','restart','vless','tcp')
def rate(code,fixed=False):return single('repeat-'+code,'rate','rate','vless','tcp','guard','2','3',*(['fixed'] if fixed else []))
def api(s):return ['life-ow24-'+s,'python3','-Bu','vm/life/r9api.py',s]
plus=items('plus')
features=items('features')
extra=[v for v in items('extra6') if v[0]!='extra-restart']
trace=[v for v in items('trace') if v[0] in ('trace-monitor','trace-off')]
slow=single('recheck-patient-peer','slowpeer','flow','vless','tcp')
priority=['test-cancel','test-service','test-overlap','test-web','test-rollback','test-flow']
features.sort(key=lambda job:priority.index(job[0]) if job[0] in priority else 90)
queue=[single('network-protocols','protocol','extras'),restart('r10'),api('api'),*features[:2],*trace,api('expiry'),*features[2:6],api('newapi'),rate('rate'),extra[0],rate('fixed',True),*features[6:9],slow,*plus[-2:],*features[9:12],*plus[:3],*features[12:15],*extra[1:3],*features[15:18],*extra[3:],*plus[3:-2],*features[18:],restart('last')]
remove=[['life-'+fw+'-remove','python3','-Bu','vm/life/removal.py',fw]for fw in ['ow24','im24','is24']]
start=items('start')
matrix=items('matrix')
tasks=[start[:2]+remove+start[2:],queue[:1]+queue[2:],matrix]
queue=[queue[1]]
while any(tasks):
 for a,num in zip(tasks,[1,2,1]):
  queue.extend(a[:num]);del a[:num]
assert len(queue)==82
duets=[via('paired-'+s,'pwxr','bootpair',s)for s in ['normal','trial','swap']]
assert len(queue)==len(set(a[0] for a in queue))
def run(row):
 code,*cmd=row
 def stamp(tag):
  with open('logs/queue.out','a')as f:print(time.strftime('%H:%M:%S'),code,tag,file=f)
 with open('logs/'+code+'.task','x')as f:
  stamp('start')
  ret=sp.run(cmd,env={**os.environ,'GROUP7':code},stdout=f,stderr=sp.STDOUT)
  stamp(ret.returncode)
def pull():
 while True:
  with P('logs/queue.lock').open('a')as lf:
   fcntl.flock(lf,fcntl.LOCK_EX)
   job=next((row for row in queue if not P('logs/'+row[0]+'.claimed').exists()),None)
   if not job:return
   P('logs/'+job[0]+'.claimed').touch(exist_ok=False)
  run(job)
if __name__=='__main__':
 if sys.argv[1]=='init':
  open('logs/queue.json','x').write(json.dumps(queue+duets,indent=1))
  print(len(queue),len(duets))
 elif sys.argv[1]=='duet':
  for row in duets:run(row)
  pull()
 else:
  with cf.ThreadPoolExecutor(int(sys.argv[1]))as pool:list(pool.map(lambda n:pull(),range(int(sys.argv[1]))))

