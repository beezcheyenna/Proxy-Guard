# Browser-only QA for the private offline evidence reader, not a LuCI substitute.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,shutil,socket,threading,time
from pathlib import Path as P
sys.path.insert(0,'scripts/grid')
from runner import Case,Machine,BROWSER,image,sha,save
os.environ['GROUP7']='reader';os.environ['CAP7']='8'
with Case('ow25','none','reader')as c:
 c.info['fw']='none';c.info['description']='isolated report reader smoke test, no router';c.record()
 kit=c.tmp/'reader';(kit/'ui').mkdir(parents=True)
 shutil.copy('scripts/grid/ui/start.sh',kit/'ui/start.sh')
 shutil.copy('viewer_check.cjs',kit/'ui/check.cjs')
 shutil.copy('UI实测矩阵.html',kit/'QA.html')
 import json
 results=json.loads(P('analysis/matrix-summary.json').read_text())
 for fw in ['is24','ow25','im24']:
  src=P(results[fw]['folder'])
  (kit/src).mkdir(parents=True)
  for f in src.glob('*.png'):
   if f.name.startswith(('zh-320','ru-320','zh-768')):shutil.copy(f,kit/f)
 c.info['kit']={str(p.relative_to(kit)):sha(p) for p in kit.rglob('*') if p.is_file()}
 (kit/'sha256sums').write_text(''.join(f'{v}  {n}\n'for n,v in c.info['kit'].items()))
 disk=c.tmp/'kit.raw';image(disk,48,kit)
 sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);sock.bind(str(c.tmp/'link'));sock.listen(1)
 def drop():
  with sock.accept()[0] as a:
   try:
    while a.recv(65536):pass
   except OSError:pass
 threading.Thread(target=drop,daemon=True).start()
 b=Machine(c,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',disk],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 b.do('sh /mnt/qa/ui/start.sh >/mnt/out/browser.log 2>&1; r=$?; tail -c 620 /mnt/out/browser.log; exit $r','ui-tail.txt',170)
