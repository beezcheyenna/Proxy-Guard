if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
u=P('scripts/flows/ui/check.cjs')
s=u.read_text().replace("async function openPage(",u.with_name('observe.cjs').read_text()+"\nasync function openPage(").replace('p=await ctx.newPage();','p=await ctx.newPage();await observe();').replace('for(let i=1;i<=12;i++)','for(let i=1;i<=3;i++)')
u.write_text(s)
u=P('scripts/flows/ui_run.py')
s=u.read_text().replace(" watch=None;errors=[]"," g.do('sh /mnt/qa/guest/timeline.sh </dev/null >/mnt/out/sampling.log 2>&1 & echo tracking','watch.txt')\n watch=None;errors=[]").replace("  if watch:watch.join()", "  g.do('touch /tmp/end-sampling; /etc/init.d/proxy-guard status; ubus call service list|grep -A 10 proxy-guard|head -n 20','service-end.txt')\n  if watch:watch.join()")
u.write_text(s)
