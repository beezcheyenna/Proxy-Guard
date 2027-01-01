if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import shutil,sys,json,subprocess as sp,os,time,re,concurrent.futures as cf
from pathlib import Path
root=Path(__file__).resolve().parent
os.chdir(root);os.umask(0o077)
name=sys.argv[1]
assert re.fullmatch('[a-zA-Z0-9_-]+',name)
tasks=[line.split()for line in sys.stdin if line.strip()and not line.startswith('#')]
path=root/'records'/name
path.mkdir()
code=path/'program';code.mkdir()
for n in ['runner.py','ui_run.py','duet.py']:shutil.copy2(n,code/n)
for n in ['guest','ui']:shutil.copytree(n,code/n)
if os.getenv('EXT'):
 ex=root/'extras'/os.environ['EXT']
 for asset in ex.rglob('*'):
  rel=asset.relative_to(ex)
  if asset.is_file() and (rel.parts[0]in ('guest','ui') or rel.name in ('ui_run.py','duet.py')):shutil.copy2(asset,code/rel)
 assert (code/'guest/init.sh').read_bytes()==(root/'guest/init.sh').read_bytes()
(path/'plan.json').write_text(json.dumps(tasks,indent=1))
def work(pair):
 i,task=pair
 fn=path/(str(i).zfill(3)+'-'+'-'.join(task)+'.log')
 with fn.open('w') as f:rc=sp.call([sys.executable,'-Bu',str(code/'runner.py'),*task],stdout=f,stderr=sp.STDOUT)
 print(i,*task,rc,fn.read_text().strip().split('\n')[-1][:96],flush=True)
 with (path/'receipts.jsonl').open('a') as f:print(json.dumps({'task':task,'time':time.time(),'rc':rc,'log':fn.name}),file=f)
 return rc
with cf.ThreadPoolExecutor(int(sys.argv[2])) as pool:rcs=list(pool.map(work,enumerate(tasks)))
print('executed',len(rcs),'incomplete',sum(bool(x)for x in rcs))
sys.exit(int(any(rcs)))
