if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import *
os.chdir(Q)
class Render(Case):
 def __init__(self):
  super().__init__('ow24','none','report')
  self.path=Q/'report-validation'/('preview-'+self.tmp.name)
  self.path.parent.mkdir(exist_ok=True)
with Render() as c:
 work=c.tmp/'work';work.mkdir()
 (work/'ui').mkdir()
 shutil.copy2(Q/'ui/start.sh',work/'ui/start.sh')
 shutil.copy2(Q/'reportview.cjs',work/'ui/check.cjs')
 path=Q/'REPORT.zh-CN.html'
 c.info['html_digest']=sha(path)
 shutil.copy2(path,work/path.name)
 media=c.tmp/'report.raw'
 image(media,24,work)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as sock:
  sock.bind(str(c.tmp/'link'));sock.listen(1)
  b=Machine(c,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',media],True)
  b.boot()
  b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cat /proc/uptime','mounted.txt')
  b.do('sh /mnt/qa/ui/start.sh >/mnt/out/browser.log 2>&1; r=$?; tail -c 330 /mnt/out/browser.log; exit $r','render.txt',160)
print((c.path/'browser/evidence/proof.jsonl').read_text())
