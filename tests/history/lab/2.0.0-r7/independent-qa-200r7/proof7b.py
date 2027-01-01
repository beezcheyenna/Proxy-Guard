if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/proof7b');shutil.copytree('scripts/proof7',kit)
p=kit/'ui/check.cjs'
s=p.read_text().replace('确认保留此配置)$/.test(e.innerText.trim())','确认保留此配置)$/i.test(e.textContent.trim())')
old="     if(!check.trial?.hit&&check.tab?.hit){"
assert s.count(old)==1
s=s.replace(old,"""     if(dt>950&&!check.trial?.hit&&check.tab&&!check.tab.hit&&!check.body.includes('modal-overlay-active')){
      await p.locator('.cbi-tabmenu li[data-tab="'+dest+'"]').first().scrollIntoViewIfNeeded({timeout:1800}).catch(()=>{})
      mark(name+'.scrolled',dt)
     }
     if(!check.trial?.hit&&check.tab?.hit&&!check.body.includes('modal-overlay-active')){""")
p.write_text(s)

