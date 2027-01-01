if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
f=P('scripts/upgrade/ui/measure.cjs')
s=f.read_text()
k="   await shot('toolbar-after-'+width)"
assert k in s
s=s.replace(k,k+"""
   if(width===768){
    const rect=await bar.locator('.cbi-button').last().boundingBox()
    await p.mouse.click(rect.x+rect.width/2,rect.y+rect.height/2)
    const dialog=p.locator('body.modal-overlay-active .modal .pg-dialog-actions').last()
    await dialog.waitFor({state:'visible',timeout:14000})
    await sleep(650)
    mark('toolbar.diagnostic',await dialog.locator('button').count(),2)
    await shot('toolbar-diagnostic-768')
    await dialog.locator('button').last().click({timeout:4000});await sleep(820)
    mark('toolbar.closed',await p.locator('body.modal-overlay-active').count(),0)
   }""")
f.write_text(s)

