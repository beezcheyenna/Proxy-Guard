"""Derive immutable r10 flow kits from the completed seven r9 kits."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import json,hashlib,shutil,subprocess,sys,re
old=P((_lab_root + '/projects/2.0.0-r9'))
q=P((_lab_root + '/projects/2.0.0-r10'))
assert P.cwd()==q
digest=sys.argv[1]
assert re.fullmatch(r'[0-9a-f]{64}',digest)
h=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
plan=json.loads((old/'flows/plan.json').read_text())
assert plan['sha']==h(old/'candidate/SHA256SUMS')
def convert(s):
 return s.replace(old.name,q.name).replace(plan['sha'],digest).replace("'r9'","'r10'").replace('2.0.0 (r9)','2.0.0 (r10)').replace('2.0.0 r9','2.0.0 r10').replace('checks/r9.json','checks/r10.json').replace('VER[1]','VER[1:]').replace('case "$v" in 9)','case "$v" in 10)').replace(r'\s*9\b',r'\s*10\b').replace("==9","==10").replace("b'9\\n'","b'10\\n'").replace("0-r?9(","0-r?10(")
sample="""
 const toolbar=await p.locator('#pg-tools .pg-tools-row > .cbi-button').evaluateAll(els=>els.map(el=>{
  const s=getComputedStyle(el),r=el.getBoundingClientRect()
  return {tag:el.tagName,label:el.textContent.trim(),color:s.color,background:s.backgroundColor,radius:s.borderRadius,box:[r.x,r.y,r.width,r.height],text:[el.clientWidth,el.scrollWidth,el.clientHeight,el.scrollHeight]}
 }))
 mark('toolbar.render',toolbar.length===7&&toolbar.filter(b=>b.tag==='A').length===1&&toolbar.every(b=>b.box[2]>0&&b.box[3]>0&&b.text[1]<=b.text[0]+1&&b.text[3]<=b.text[2]+1),true,toolbar)
 await screen('toolbar-installed')
 """
for r in plan['cases']:
 k=r['id'];kit=P(r['script'])
 assert (kit.parent==P('flows') and kit.name.startswith('kit-')) or kit==P('scripts/flows')
 assert '<=8' in (old/kit/'vmguard.py').read_text()
 for name,sha in r['pinned'].items():assert h(old/kit/name)==sha
 shutil.copytree(old/kit,kit)
 for name in ['runner.py','vmguard.py','guest/init.sh','ui/check.cjs']:
  f=kit/name
  s=convert(f.read_text())
  if name=='runner.py':
   assert s.count('VER[1:]')==3 and digest in s and r'\s*10\b' in s
  if name=='guest/init.sh':assert 'case "$v" in 10)' in s
  if name=='ui/check.cjs':
   assert '2.0.0 (r10)' in s
   if k in ('04','05'):
    needle="async function tools(){\n await openPage();await later()\n" if k=='05' else "async function current(){\n await openPage()\n await tab('general')\n await p.setViewportSize({width:390,height:844});await sleep(500)\n"
    assert s.count(needle)==1
    s=s.replace(needle,needle+sample)
  f.write_text(s)
 for f in kit.glob('*.py'):compile(f.read_text(),str(f),'exec')
 subprocess.run(['node','--check',kit/'ui/check.cjs'],check=True)
 r['baseline']=r['pinned']['runner.py']
 r['pinned']={str(f.relative_to(kit)):h(f)for f in kit.rglob('*') if f.is_file()}
for name in ['dispatch.py','progress.py','read.py','results.py','timeline.py','pair.py','shots.py','edges.py','verify.py','final-check.sh','audit.py','report.py']:
 f=P('flows')/name
 s=convert((old/f).read_text())
 if name=='report.py':s='\n'.join(l for l in s.splitlines() if '首个 flows-01r' not in l)+'\n'
 if name.endswith('.py'):compile(s,str(f),'exec')
 f.write_text(s)
assert len(plan['cases'])==7
plan['sha']=digest
P('flows/plan.json').write_text(json.dumps(plan,indent=1))
