if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,re,hashlib,collections
d=P('status')
def sig(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def table(name):return list(csv.DictReader((d/(name+'.tsv')).open(encoding='utf-8-sig'),delimiter='\t'))
def jl(p):return [json.loads(l)for l in p.read_text().splitlines()]
allcases=json.loads((d/'results.json').read_text())
executed=[k for k,v in allcases.items() if v['result']=='executed']
for p in sorted(d.glob('status-*.sha256')):
 for l in p.read_text().splitlines():
  sha,f=l.split()
  assert sig(P(f))==sha
for f in sorted(d.glob('*.tsv')):
 text=f.read_text()
 assert not re.search(r'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|(?:passw(?:or)?d|secret|bearer|session|token)\s*[:=]\s*\S+|config (?:proxy_guard|passwall)',text),f
for row in table('局部截图'):
 p=d/row['路径']
 assert p.is_file() and p.suffix=='.png' and sig(p)==row['SHA256']
for k,v in allcases.items():
 if k not in executed: continue
 r=P(v['dir']);j=jl(r/'browser/evidence/ui.jsonl')
 base=(r/'ow25/base.txt').read_text()
 pkg=(r/'ow25/evidence/packages-after').read_text()
 assert all(text in base for text in ['OpenWrt 25.12.6','r33311-981c978eff','6.12.112','fresh'])
 assert all(text in pkg for text in ['luci-app-passwall-26.12.13-r1','luci-theme-bootstrap-26.288.56989~75a306d','xray-core-26.11.9-r1','luci-app-proxy-guard-2.0.1-r2'])
 assert v['routerExit']==v['browserExit']==0 and v['complete'] and v['driverError'] is None
 assert j[0]['id']=='browser' and j[0]['value']=='158.0.8127.18'
 for i,row in enumerate(j):
  if row['id'] not in ('http','js-error'):continue
  assert row['detail']=='/cgi-bin/luci/' and (row['value']==403 or row['value'].startswith('RPC call to uci/get failed with error -32002: Access denied'))
 print(k,'stages',v['stages'],'ui+rtr',v['jsPassed'],v['guestPassed'],'uiReview',v['jsReview'],'rtrReview',v['guestReview'],'clicks',v['clicks'],'land403',v['httpCount'],'accessDenied',v['jsErrorCount'],'site',[(x['id'],x['value'][0])for x in j if x['id'].startswith('land-')])
 print('sections',collections.Counter(x['value']['width']for x in j if x['id'].startswith('panel.')))
for key in ['jsPassed','jsReview','guestPassed','guestReview','stages','clicks','rpc','png','httpCount','jsErrorCount']:
 print(key,sum(len(allcases[k][key])if isinstance(allcases[k][key],list)else allcases[k][key]for k in executed))
for t,k in [('检查','结果'),('交互明细','中左右上下'),('实际放行','放行状态'),('访问比对','结果'),('访问比对','心跳观测'),('事件比对','实际显示'),('局部截图','区域')]:
 print(t,k,collections.Counter(x[k]for x in table(t)if x['组']in executed))
print('screens',sum(x['组']in executed for x in table('局部截图')))
print('panels',sum(x['组']in executed and x['项'].startswith('overflow.')for x in table('检查')))
print('links',len([x for x in re.findall(r'\]\(([^)]+)\)',(d/'状态测试.md').read_text()if(d/'状态测试.md').exists()else'')if (d/x.split('#')[0]).exists()]))

