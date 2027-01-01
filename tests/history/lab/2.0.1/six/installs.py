if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,csv,collections,re
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
items=json.loads(P('checks/r2.json').read_text())
assert sha(P('candidate/SHA256SUMS'))==items['sha']==P('checks/locked.sha256').read_text().strip()
assert all(sha(P('candidate')/n)==h for n,h in items['items'].items())
sums={k[67:]:k[:64]for k in P('checks/build201-ui.sha256').read_text().splitlines()}
assert len(sums)==10
count=collections.Counter()
with open('analysis/安装明细.csv','w',encoding='utf-8-sig')as f:
 w=csv.writer(f); w.writerow('分组 来宾 场景 结果 安装件 摘要 启动时为空 版本 修订号 初始启用 JS数 LMO数 事件文件数 证据'.split())
 for p in sorted(P('runs').glob('*/case.json')):
  m=json.loads(p.read_text());code=m['code'];fw=m['fw'];folder=p.parent/fw
  if code=='reader'or m['result']=='in-progress':continue
  if not (folder/'resources.txt').is_file():print('unverified',code);continue
  info=(folder/'resources.txt').read_text()
  baseline=(folder/'base.txt').read_text()
  verify=(folder/'verify.txt').read_text()
  src=folder/'evidence'
  n=next(k for k,v in items['items'].items()if v in verify)
  h=items['items'][n]
  assert n in m['kit']and m['kit'][n]==h and m['kit']['proxy-guard-local.pem']==items['items']['proxy-guard-local.pem']
  assert re.search(r'2\.0\.1-r?2(?:\s|$)',verify) and 'fresh'in baseline
  assert 'luci-app-proxy-guard'not in(src/'packages-before').read_text()
  factory=json.loads((src/'factory.json').read_text())
  assert (factory['version'],factory['package_release'],factory['enabled'])==('2.0.1',2,False)
  for k,v in sums.items():
   expected=k.removeprefix('www/luci-static/resources/')if k.startswith('www/')else '/'+k
   assert v+'  '+expected in info,(code,k)
  count[m['result'],n.split('.')[-1]]+=1
  w.writerow([code,fw,m['scenario'],m['result'],n,h,True,factory['version'],factory['package_release'],factory['enabled'],4,5,1,folder])
print(count)

