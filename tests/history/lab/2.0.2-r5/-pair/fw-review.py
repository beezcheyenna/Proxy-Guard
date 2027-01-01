"""Peer comparison of the shared/exclusive fw4 lock against permit changes. Samples do not prove hold durations."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv, json, sys, collections
out=P('analysis')
def emit(filename,header,rows):
 with (out/filename).open('w',encoding='utf-8-sig',newline='')as dst:
  w=csv.writer(dst); w.writerow(header.split()); w.writerows(rows)
def load(name):
 for item in map(json.loads,(d/(name+'.jsonl')).open()):
  if start<=item['t']<end:yield item
def peak_gap(t):
 return round(max((v-u for u,v in zip(t,t[1:])),default=0),4)
def overlap(x):
 if 'fast-watch.uc' in x[4]:return 'fast-watch.uc'
 if x[3].startswith('proxy-guard-cor'):return 'proxy-guard-core'
 return x[3]
def q(v):return round(v,4)
summary=[];writes=[];occ=[];table=[]
for stage in sys.argv[1:]:
 for lane in 'AB':
  name=stage+'-'+lane;d=P('runs')/name/'is24/evidence'
  score=json.load((out/(name+'-score.json')).open())
  start=score['start_mono'];end=score['end_mono']
  locks=list(load('locks'));hist=[];modes=collections.Counter();distinct=collections.defaultdict(set)
  for row in locks:
   tm=row['clock']
   group=[t for t in row['holders'] if t[0]=='/var/run/fw4.lock'and not t[-1]]
   applied=[t for t in group if 'passwall-path-sync.uc' in t[4]]
   extra=[t for t in group if t not in applied]
   modes_here={h[1]for h in applied}
   for m in modes_here:
    modes[m]+=1
    distinct[m].update(t[2] for t in applied if t[1]==m)
   co=sorted(set(overlap(t) for t in extra if t[1]=='READ'))
   if 'READ' in modes_here:
    for k in co:modes['with:'+k]+=1
    if co:modes['joint']+=1
   if applied:
    occ.append([name,q(tm-start),q(row['t']-start),','.join(sorted(modes_here)),','.join(t[2]for t in applied),','.join(co),','.join(t[2]for t in extra if t[1]=='READ')])
    hist.append((tm,modes_here,co))
  states=collections.defaultdict(list)
  for row in load('state-history'):
   f=row['name']
   if f not in {'status.json','heartbeat.json','fast.json'}:continue
   l=(row.get('delta')or{}).get('lease_write')
   if l:states[f].append((row,l))
  joined=[]
  for f,label in [('fast.json','服务'),('heartbeat.json','心跳'),('status.json','主')]:
   vs=states[f]
   times=[row['ns']/1e9 for row,v in vs if v['result']=='applied'and not v.get('revocation')]
   busy=[v for row,v in vs if v['result']=='busy']
   joined.extend([len(times),peak_gap(times),len(busy),sum(bool(v.get('revocation'))for row,v in vs)])
   for i,(row,v)in enumerate(vs):
    t=row['t']
    # History timestamps are sample times. Do not impute continuous lock ownership.
    prev=[entry for entry in hist if t-.5<=entry[0]<=t]
    kind=v['result']
    follow=next(((q(u['t']-start),w['result'])for u,w in vs[i+1:] if w['result']!='busy'),(None,None)) if kind=='busy' else (None,None)
    writes.append([name,label,q(t-start),row['ns'],v.get('checked_uptime'),kind,bool(v.get('revocation')),v.get('lock_wait_ms'),v.get('attempt_ms'),sum('READ'in x[1]for x in prev),sum('WRITE'in x[1]for x in prev),*follow])
  summary.append([name,score['version'],'固定'if score['fixed']else'变化',len(locks),modes['READ'],modes['WRITE'],len(distinct['READ']),len(distinct['WRITE']),modes['joint'],modes['with:fast-watch.uc'],modes['with:proxy-guard-core'],*joined])
  ops=collections.Counter((r['table'],r['op'])for r in load('events'))
  table.append([name,score['version'],'固定'if score['fixed']else'变化',*[ops['proxy_guard_path',k] for k in (9,11,6,8,12,14)],sum(n for (t,k),n in ops.items() if t=='proxy_guard_path'),sum(n for (t,k),n in ops.items() if t=='passwall' and k in (12,14))])
emit('共享独占与许可.csv','轮次 版本 地址 锁快照数 同步持READ快照 同步持WRITE快照 持READ不同PID数 持WRITE不同PID数 同时有其他READ快照 同时有fast-watch读锁 同时有原生核心读锁 服务授予或续期数 服务成功写入最大间隔秒 服务报忙 服务撤回尝试 心跳授予或续期数 心跳成功写入最大间隔秒 心跳报忙 心跳撤回尝试 主授予或续期数 主成功写入最大间隔秒 主报忙 主撤回尝试',summary)
emit('共享独占明细.csv','轮次 采锁开始秒 采锁完成秒 同步锁类型 同步PID 同期其他读锁进程 同期其他读锁PID',occ)
emit('许可写入明细.csv','轮次 许可 采到时刻秒 状态文件时间ns 核验开机秒 写入结果 撤回 等锁记录毫秒 本次耗时毫秒 前半秒同步READ样本 前半秒同步WRITE样本 报忙后下次非忙时刻秒 后续结果',writes)
emit('私有规则变动.csv','轮次 版本 地址 添加集合消息 删除集合消息 添加规则消息 删除规则消息 添加元素消息 删除元素消息 私有表消息总数 PassWall表元素消息',table)
print('fw4 samples and state file writes',summary)
