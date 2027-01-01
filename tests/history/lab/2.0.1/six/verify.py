if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from check_source import P,changed,b,dev,snap,sha,manifest
import json,sys,csv,re,urllib.parse
assert sha(P('source.sha256'))=='3c95d61d831f1054db63bb5d18bce29c1707c616033335121e440bf1ec46f967'
assert sha(P('candidate/SHA256SUMS'))=='f0dc2b7fcae8e0ceda6a2e2c2a7fd1d9a6661a37177035661158492e72e7aafa'
for name,root in [('evidence.sha256',P('.')),('candidate/SHA256SUMS',P('candidate'))]:
 digest=manifest(P(name))
 for path,value in digest.items():assert sha(root/path)==value,path
 print('Verified',len(digest),name)
state=json.loads(P('checks/shutdown.json').read_text())
assert not state['active_QEMU']and not state['remaining_images_or_dirs']and state['nonzero']==0 and state['boots']==state['exits']
print('VM boots / exits',state['boots'],state['exits'])
rows=list(csv.DictReader(P('analysis/安装明细.csv').open(encoding='utf-8-sig')))
print('VM installs',len(rows),[r['分组']for r in rows])
assert all((r['版本'],r['修订号'],r['JS数'],r['LMO数'],r['启动时为空'])==('2.0.1','2','4','5','True')for r in rows)
for f in P('runs').glob('*/case.json'):
 case=json.loads(f.read_text())
 assert case['code'].startswith('six-'),case['code']
 print(case['code'],case['result'])
if '--final' in sys.argv:
 assert all(sha(dev/k)==b[k]for k in changed)
 assert snap(dev)==b
 print('Installed source identical',len(changed))
 links=0
 for f in [P('修复与复测.md')]+[p for n in ['guide6','control6','status6','checks']for p in P(n).glob('*.md')]:
  for link in re.findall(r'\]\(([^)\n]+)\)',f.read_text()):
   name=urllib.parse.unquote(link.strip('<>').split('#')[0])
   if not name or '://'in name:continue
   assert (f.parent/name).exists(),(f,name)
   links+=1
 print('Report links',links)
 dest=P('SHA256SUMS')
 paths=sorted(f for f in P('.').rglob('*')if f.is_file()and f.name!='.DS_Store'and f!=dest)
 dest.write_text(''.join(sha(f)+'  '+str(f)+'\n'for f in paths))
 print('Final manifest',len(paths),sha(dest))
