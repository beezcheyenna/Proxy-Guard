if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
p=P('scripts/control6')
src=P('scripts/base')
assert p.parent.parent.resolve().name=='2.0.1'
assert '2.0.1' in (src/'runner.py').read_text()
shutil.copytree(src,p)
s=(src/'ui/check.cjs').read_text()
s=s[:s.index('async function inspect()')]
s=s[:s.index(" if(scene==='ui-board'")] + s[s.index(" p.on('dialog'"):]
s=s[:s.index("  mark('wizard.dismiss'")]+" }\n}\n"
s+=P('control6/check-tail.cjs').read_text()
(p/'ui/check.cjs').write_text(s)

