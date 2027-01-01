"""Independent comparison using only the r10 monotonic timestamps."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,json,collections
from pathlib import Path as P
from review import rows,read
out={}
a=json.loads(read(P('net/analysis.json')))
def wr(path):
 f=P(path).open('w',encoding='utf-8-sig',newline='')
 return f,csv.writer(f)
f,w=wr('net/重载收发.csv')
g,v=wr('net/重载状态.csv')
w.writerow(['轮次','连续组','命令完成后起点秒','命令完成后终点秒','阶段','IPv4 TCP','IPv4 UDP','IPv6 TCP','IPv6 UDP','IPv4 TCP 重传','IPv6 TCP 重传','起点前最近状态秒','起点前最近判定','起点前最近阻断原因','结束后最近状态秒','结束后最近判定','结束后最近阻断原因','首个到站秒','最后到站秒'])
v.writerow(['轮次','命令完成后秒','窗口','判定','原因','说明','剩余许可秒','心跳状态码','快检阶段','过时状态'])
for k in ['net-D','net-D2','net-E','net-H']:
 if k not in a or a[k]['status']!='executed':continue
 r=a[k]
 d=P(r['path'])/r['platform']/'evidence'
 markers={x['step']:x['t'] for x in rows(d,'milestones')}
 start=markers['fw4-begin']
 end=markers['fw4-reload']
 rel=lambda n:round(n-end,3)
 state=rows(d,'transitions')
 packets=rows(d,'sent')
 hits=collections.defaultdict(list)
 for x in rows(d,'arrivals'):hits[x['tag']].append(x['t'])
 for y in state:v.writerow([k,rel(y['t']),y['label'],y['verdict'],'/'.join(y['causes'] or []),y['reason'],y['permit'],y['http'],y['fast'],y['stale']])
 blocked=[y for y in state if y['t']>=end and y['verdict']=='blocked']
 allowed=[y for y in state if y['t']>=end and y['verdict']=='allowing']
 off=[y for y in state if y['t']>=end and y['verdict']=='off']
 point={'duration':round(end-start,3),'after_return':{'blocked':len(blocked),'allowed':len(allowed),'off':len(off)},'first_block':rel(blocked[0]['t']) if blocked else None,'first_allow':rel(allowed[0]['t']) if allowed else None,'causes':dict(collections.Counter('/'.join(y['causes'] or []) for y in blocked)),'series':r['continuity']}
 first_recovered=next((y['t'] for y in allowed if blocked and y['t']>blocked[-1]['t']),None)
 point['first_after_block']=rel(first_recovered) if first_recovered else None
 out[k]=point
 def event(y):return [rel(y['t']),y['verdict'],'/'.join(y['causes'] or [])] if y else ['','','']
 abnormal=[];postfirst=[]
 for x in packets:
  part='重载前' if x['t']<=start else '重载命令内或跨界' if x['start']<end else '命令返回后'
  rx=[t for z in x['probes'] for t in hits[z['tag']]]
  before=next((y for y in reversed(state) if y['t']<=x['start']),None)
  after=next((y for y in state if y['t']>=x['t']),None)
  flags=[z['echo'] for z in x['probes']]
  retry=[z.get('retrans') for z in x['probes'] if z['proto']=='tcp']
  w.writerow([k,x['n'],rel(x['start']),rel(x['t']),part,*['有' if z else '无' for z in flags],*retry,*event(before),*event(after),rel(min(rx)) if rx else '',rel(max(rx)) if rx else ''])
  if not all(flags):abnormal.append(x['n'])
  if x['start']>end and all(flags):postfirst.append(x)
 point['non_full_groups']=abnormal
 point['first_full_after_last_non_full']=next((dict(group=p['n'],start=rel(p['start']),complete=rel(p['t'])) for p in postfirst if not abnormal or p['n']>max(abnormal)),None)
 point['tail_full']=len([p for p in postfirst if not abnormal or p['n']>max(abnormal)])
 point['heartbeats']=dict(collections.Counter(str(y['status'])for y in rows(d,'https-begin')if y['host']=='hb.pghb.app' and y['t']>end and (not first_recovered or y['t']<first_recovered)))
f.close()
g.close()
print(json.dumps(out,ensure_ascii=False))
P('net/reload.json').write_text(json.dumps(out,ensure_ascii=False,indent=1)+'\n')
