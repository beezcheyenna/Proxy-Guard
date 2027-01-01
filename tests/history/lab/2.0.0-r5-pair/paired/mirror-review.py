if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import json,csv,hashlib,sys,re
out=P('analysis')
rows=[];summary=[]
def sig(t):return hashlib.sha256(t.encode()).hexdigest()
def events(name):
 for i in (d/(name+'.jsonl')).open():
  yield json.loads(i)
def normalize(t):
 return re.sub(r'\s*# handle \d+|counter packets \d+ bytes \d+| expires [\w.]+','',t)
def strip_ttls(t):
 return re.sub(r' timeout [0-9][\w.]*','',normalize(t))
for stage in sys.argv[1:]:
 for side in 'AB':
  label=stage+'-'+side;d=P('runs')/label/'is24/evidence'
  s=json.loads((out/(label+'-score.json')).read_text())
  if not s['fixed']:continue
  a,b=s['start_mono'],s['end_mono']
  idx={}
  for e in events('state-history'):
   if e['name']=='pw-decision.json':
    for source,v in (e.get('delta',{}).get('sets')or{}).items():
     for z in v:idx[z['name']]=(source,z['grants'])
  before,after=[(d/(f+'.nft')).read_text().split('table inet proxy_guard_path',1)[1].split('\n}',1)[0]for f in ('qualified','after-sessions')]
  g={'same_except_counter_handle_expiry':normalize(before)==normalize(after),'same_except_counter_handle_expiry_and_timeout':strip_ttls(before)==strip_ttls(after),'before_untimed':sig(strip_ttls(before)),'after_untimed':sig(strip_ttls(after))}
  summary.append({'run':label,'snapshot_comparison':g,'map':idx})
  parts=[]
  for v in events('nft-event'):
   if a<=v['t']<b and ' inet proxy_guard_path 'in v['text']:
    if not parts or v['t']-parts[-1][-1]['t']>10:parts.append([])
    parts[-1].append(v)
  for k,group in enumerate(parts,1):
   cnt=Counter(' '.join(e['text'].split()[:2])for e in group)
   changes=[]
   for v in group:
    m=re.search(r'^add element inet proxy_guard_path (\w+) \{ (\S+) timeout (\d+)s ',v['text'])
    if m:changes.append([m[1],*idx.get(m[1],('?',None)),int(m[3])])
   for copy,src,grant,ttl in (changes or [['','',None,None]]):
    rows.append([label,k,round(group[0]['t']-a,4),round(group[-1]['t']-a,4),cnt['delete set'],cnt['add set'],cnt['delete rule'],cnt['add rule'],src,copy,grant,ttl,g['same_except_counter_handle_expiry_and_timeout']])
with (out/'固定地址规则重建.csv').open('w',encoding='utf-8-sig',newline='')as f:
 w=csv.writer(f);w.writerow('轮次机位 批次 通知起点秒 通知终点秒 删除集合 新建集合 移除规则 添加规则 原集合 私有集合 是否允许类 复制超时秒 排除句柄计数器与时间后前后私有表一致'.split());w.writerows(rows)
(out/'fixed-map.json').write_text(json.dumps(summary,indent=2))
