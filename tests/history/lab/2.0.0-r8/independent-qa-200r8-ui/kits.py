if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,json
def source_path(m):
 name=m['code']
 history={'flows-06':'flows/kit-06','flows-05r':'flows/kit-05r','flows-01':'flows/observer-initial','flows-01r':'flows/observer-01r','flows-02':'flows/kit-02','flows-03':'flows/kit-03','flows-04':'flows/kit-04'}
 return P(history.get(name,m['script']))
def verify(root,m):
 kit=root/source_path(m)
 sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
 for n,h in {'runner.py':m['runner'],**m['kit']}.items():
  if n.startswith(('ui/','guest/'))or n=='runner.py':assert sha(kit/n)==h,(m['code'],n)
if __name__=='__main__':
 for p in sorted(P('runs').glob('*/case.json')):
  m=json.loads(p.read_text())
  if m['result']!='executed' or m['code']=='reader':continue
  verify(P.cwd(),m);print(m['code'],source_path(m),'OK')
