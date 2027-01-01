if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def edge():
 windows=[];records=[];changes=[];annot=[];meta=[]
 for i,r in files.items():
  if not i.startswith('T'):continue
  _,c,d,b=load(i)
  if c['scenario']!='schedule4' or c['result']!='executed':continue
  sel=lambda name:list(lines(d/(name+'.jsonl')))
  m=sel('milestones')
  plan=next(z for z in m if z['step']=='scheduled:plan')
  a,b0=plan['begin'],plan['end']
  stamps=[z['wall']-z['t'] for z in m if 'wall'in z and z['step']in ('natural:start','natural:end','timer:point')]
  delta=statistics.median(stamps)
  arrivals={t['tag']:t['t']for t in sel('arrivals')}
  echoes={t['tag']:t['t']for t in sel('schedule-echo')}
  edge=sel('schedule-send');groups=sel('sent');pings=sel('ping');visits=sel('visits')
  meta.append([i,c['fw'],c['client'],a,b0,round(max(stamps)-min(stamps),4),sorted({x.get('ip')for x in visits if x.get('ip')}),len([z for z in sel('events')if z['table']=='passwall'and z['op']in (12,14)])])
  for t in edge:
   tag=t['tag'];seen=arrivals.get(tag);ack=echoes.get(tag)
   records.append([i,t['version'],tag,round(t['wall']-a,5),round(t['wall']-b0,5),round(seen+delta-b0,5)if seen else '',round(ack+delta-b0,5)if ack else '',t.get('error','')])
  for v in ['4','6']:
   src=[t for t in edge if t['version']==v]
   for key,lo,hi in [('baseline',a-90,a),('inside',a,b0),('inside-1',a+1,b0-1),('after',b0,b0+110),('stable',b0+58,b0+110)]:
    z=[h for h in src if lo<=h['wall']<hi]
    recv=[h for h in z if h['tag']in arrivals];returned=[h for h in z if h['tag']in echoes]
    afterloss=[h for h in z if recv and h['wall']>recv[0]['wall']and h['tag'] not in arrivals]
    windows.append([i,v,key,len(z),len(recv),len(returned),round(recv[0]['wall']-lo,4)if recv else None,len(afterloss),round(afterloss[0]['wall']-lo,4)if afterloss else None,round(afterloss[-1]['wall']-lo,4)if afterloss else None])
   for label,col in [('到达',arrivals),('回应',echoes)]:
    last=None
    for h in src:
     now=h['tag']in col
     if now!=last:
      changes.append([i,v,label,round(h['wall']-a,5),round(h['wall']-b0,5),now]);last=now
  for key,lo,hi in [('baseline',a-90,a),('inside',a,b0),('after',b0,b0+110),('stable',b0+58,b0+110)]:
   sub=[p for g in groups for p in g['probes']if lo<=p['t0']+delta and p['t1']+delta<hi]
   xs=[t for t in visits if lo<=t['start']+delta and t['t']+delta<hi]
   subping=[t for t in pings if lo<=t['start']+delta and t['t']+delta<hi and t['target'].startswith('wan')]
   annot.append([i,key,len(sub),sum(t['tag']in arrivals for t in sub),sum(t['echo']for t in sub),len(xs),sum(t.get('code')==204 for t in xs),len(subping),sum(t['ok']for t in subping)])
 for fn,cols,data7 in [('clock-meta','编号 固件 客户端 开始时间戳 结束时间戳 时钟偏差跨度秒 DNS结果 PassWall地址事件',meta),('clock-packets','编号 IP 标记 相对开始发出秒 相对结束发出秒 相对结束到达秒 相对结束回包秒 发送错误',records),('clock-window','编号 IP 时段 发送 到达 回包 首次抵达包相对发送秒 首次抵达后缺收数 首个再缺收发送秒 末个再缺收发送秒',windows),('clock-shift','编号 IP 观测 相对开始秒 相对结束秒 成功',changes),('clock-control','编号 窗口 四路发出 到达 及时回包 网页 网页成功 外侧ping 回包',annot)]:
  sheet(fn+'.csv',cols,data7)
 print('schedule',meta)
 for rec in windows:
  if rec[2]in ('inside','after'):print(*rec)
 for rec in annot:
  if rec[1]=='after':print('more',*rec)
if __name__=='__main__':edge()

