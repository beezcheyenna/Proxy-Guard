if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,ast,shutil
from prepare import make
name=sys.argv[1];make(name,'adapter')
d=P('scripts')/name
def change(f,a,b):
 s=f.read_text();assert a in s,a;f.write_text(s.replace(a,b,1))
u=d/'ui/check.cjs'
change(u,"p=await ctx.newPage();","p=await ctx.newPage();await register7();")
change(u,'async function run(){',P('watch7d.cjs').read_text()+'\n'+P(sys.argv[2]).read_text()+'\nasync function run(){if(scene.startsWith("ui-r7"))return await execute7();')
m=d/'ui_run.py'
shutil.copy2('monitor7.py',d/'guest/monitor7.py')
change(m," watch=None;errors=[]", """ g.do("python3 -Bu /mnt/qa/guest/monitor7.py >/mnt/out/monitor7.log 2>&1 </dev/null & echo ready","status-monitor.txt")
 watch=None;errors=[]""")
change(m,"  if watch:watch.join()", """  if watch:watch.join()
  g.do("touch /tmp/pg-observe-stop; uci export proxy_guard > /mnt/out/end.uci; ubus -t 12 call proxy_guard status >/mnt/out/end.json; cat /proc/uptime",'record.txt')""")
ast.parse(m.read_text())

