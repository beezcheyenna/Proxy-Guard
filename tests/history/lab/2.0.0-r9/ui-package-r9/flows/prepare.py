"""Frozen r8 case kits copied into a dedicated r9 lab. No shared base, product or previous capture is modified."""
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
import csv,json,hashlib,shutil,subprocess,sys
old=P((_lab_root + '/projects/2.0.0-r8'))
q=P((_lab_root + '/projects/2.0.0-r9'))
assert P.cwd()==q
manifest=sys.argv[1]
assert len(manifest)==64
h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
cases=[]
for row in csv.DictReader((old/'flows/快照.tsv').open(),delimiter='\t'):
 key=row['编号'].split('-')[-1]
 if key not in ('01r','02','03','04','05','05r','06'):continue
 rel=P(row['脚本目录'])
 assert rel.parent==P('flows') or rel==P('scripts/flows')
 case=json.loads((old/row['运行目录']/'case.json').read_text())
 assert case['result']=='executed' and row['编号']==case['code']
 for f,e in {'runner.py':case['runner'],**{k:v for k,v in case['kit'].items() if k.startswith(('guest/','ui/'))}}.items():assert h(old/rel/f)==e
 shutil.copytree(old/rel,rel)
 for fn in ['runner.py','vmguard.py','guest/init.sh','ui/check.cjs']:
  file=rel/fn
  s=file.read_text().replace(old.name,q.name).replace("'r8'","'r9'").replace('2.0.0 (r8)','2.0.0 (r9)').replace('3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52',manifest).replace('case "$v" in 8)','case "$v" in 9)')
  if fn=='runner.py':
   assert manifest in s
   s=s.replace("  return machine\n","  assert len(list(P(Q/'src/package/root/www/luci-static/resources').rglob('*.js')))==4\n  assert re.search(r'\"package_release\"\\s*:\\s*9\\b',installed_files)\n  return machine\n")
  if fn=='guest/init.sh':assert 'case "$v" in 9)' in s
  if fn=='ui/check.cjs':
   s=s.replace("mark('js-error',e.message.slice(0,220))","mark('js-error',e.message.slice(0,220),undefined,new URL(p.url()).pathname)")
   if key=='05':
    assert "await snap('prior-draft',orig)" in s
    s=s.replace("await snap('prior-draft',orig)","await snap('prior-draft',changed)")
   if key=='06':
    s=s.replace("for(const [region,y]of [['gap',data.anchor.y+data.anchor.h-2],", """const next=Math.min(...data.rows.map(x=>x[1].y).filter(y=>y>bottom-.1))
  mark('rowspace-'+target,next>bottom&&Number.isFinite(next),true,{bottom,next})
  for(const [region,y]of [['gap',(bottom+next)/2],['anchor',data.anchor.y+data.anchor.h-2],""")
    s=s.replace("region==='gap'?undefined:target","region==='gap'?prior:target")
   if key=='04':
    insert="""const a=await button('Download report').boundingBox(),b=await button('Close').boundingBox()
 const dx=Math.max(a.x-b.x-b.width,b.x-a.x-a.width),dy=Math.max(a.y-b.y-b.height,b.y-a.y-a.height)
 mark('test.report-buttons',Math.max(dx,dy)>=7.9,true,{a,b,dx,dy})
 """
    needle="await button('View sanitized diagnostic report').click();await sleep(2400)\n "
    assert needle in s
    s=s.replace(needle,needle+insert)
   assert '2.0.0 (r9)' in s
  file.write_text(s)
 for f in rel.glob('*.py'):compile(f.read_text(),str(f),'exec')
 subprocess.run(['node','--check',rel/'ui/check.cjs'],check=True)
 cases.append(dict(id=key,script=str(rel),args=[case['fw'],case['client'],case['scenario'],*case['args']],baseline=case['runner'],pinned={str(p.relative_to(rel)):h(p)for p in rel.rglob('*')if p.is_file()}))
for f in ['read.py','results.py','timeline.py','pair.py','shots.py','edges.py','verify.py','final-check.sh']:
 s=(old/'flows'/f).read_text().replace('2.0.0 (r8)','2.0.0 (r9)').replace("get('package_release')==8","get('package_release')==9")
 (P('flows')/f).write_text(s)
assert len(cases)==7
P('flows/plan.json').write_text(json.dumps(dict(sha=manifest,cases=cases),indent=1))
