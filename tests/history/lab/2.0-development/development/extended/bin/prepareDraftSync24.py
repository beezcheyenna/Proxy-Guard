if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,shutil
u=P(os.environ['out'])/'ui';dst=u/'draftsync24';src=u/'extra3'
assert not dst.exists()and not (u/'sync-run24.py').exists()
def one(s,find,repl):
 assert s.count(find)==1,find
 return s.replace(find,repl)
launcher=one((u/'y-runner10.py').read_text(),"bucket='ui-cross'","bucket='draft-synced24'")
base=(src/'ui.cjs').read_text()
base=one(base,"for(const name of ['save_only','rollback','foreign_transaction']){","for(let i=1;i<=4;i++){\n const name='save_only';")
base=one(base,"await test(name.replaceAll('_','-'),async row=>{","await test('save-only-'+i,async row=>{")
save=(P('opt/proto/draftcheck24.js')).read_text()
assert (P('src/tests/native_browser_save_only.js')).read_text()==(src/'native_browser_save_only.js').read_text()
dst.mkdir(mode=0o700)
for f in src.iterdir():
 assert f.is_file()and not f.is_symlink()
 if f.name=='ui.cjs':(dst/f.name).write_text(base)
 elif f.name=='native_browser_save_only.js':(dst/f.name).write_text(save)
 else:shutil.copy2(f,dst/f.name)
(u/'sync-run24.py').write_text(launcher)
(u/'sync-open24.py').write_text(one((u/'runner-extra3.py').read_text(),"bucket='ui'","bucket='draft-synced24'"))
print('Static checks complete')
