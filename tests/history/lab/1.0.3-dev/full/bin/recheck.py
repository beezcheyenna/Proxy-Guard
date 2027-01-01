if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,subprocess as sp, json,time
from pathlib import Path as P
root=P(os.environ['W']);target=root/'h04'
assert root==P.cwd() and target.exists()
os.chdir(target)
env=os.environ;env.update(R=str(root),W=str(target),v=str(target/'vm'),out=str(target/'artifacts'),B=str(target/'artifacts/full-retest-102'))
fw,kind,*args=sys.argv[1:]
assert fw in ('ow24','ow25','im24','im25','is24','is25') and kind in ('stage','case','contract','special','wakebase')
def run(script,*cmd):
 print('run',script,*cmd,flush=True)
 sp.run([sys.executable,'-Bu','bin/'+script+'.py',*cmd],check=True)
if kind=='stage':
 for _ in range(180):
  if (target/'vm/base/driver-25.raw').exists():break
  time.sleep(2)
 if not (target/'vm/prepared'/(fw+'-guard.qcow2')).exists():run('stage',fw,'guard')
 run('stage',fw,'probe')
 if fw.startswith('ow') and not (target/'vm/prepared'/(fw+'-wakebase.qcow2')).exists():run('wakebase',fw)
elif kind=='contract':run('contract')
else:
 waitfor=target/'vm/prepared'/(fw+('-wakebase.json'if 'altkernel=ubuntu' in args else '-probe.json'))
 for _ in range(110):
  if waitfor.is_file():break
  time.sleep(2)
 assert json.load(open(target/'vm/prepared'/(fw+'-probe.json')))['ok']
 run(kind,fw,*args)
