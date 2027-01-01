if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
q=P('scripts/upgrade/ui')
s=P('scripts/scope/ui/check.cjs').read_text()
a=s.index("      if(await rm.count())")
b=s.index('\n',a)
s=s[:a]+"""      await rm.waitFor({state:'visible',timeout:5000})
      await sleep(800)
      const values=()=>item('dns_ports').locator('.item input').evaluateAll(xs=>xs.map(i=>i.value))
      mark('mobile.added',await values(),['53','15353'])
      const r=await rm.boundingBox()
      await p.mouse.click(r.x+r.width-18,r.y+r.height/2)
      await sleep(770)
      mark('mobile.removed',await values(),['53'])
      await p.screenshot({path:'removed.png'})"""+s[b:]
(q/'scope-click.cjs').write_text(s)
f=q/'start.sh'
s=f.read_text()
needle='exec /mnt/pg-browser/node/bin/node /mnt/qa/ui/check.cjs'
assert needle in s
s=s.replace(needle,"""/mnt/pg-browser/node/bin/node /mnt/qa/ui/scope-click.cjs ui-mobile zh-CN
"""+needle)
f.write_text(s)

