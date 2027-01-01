if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,sys,csv,ast,re
from pathlib import Path as P
out=P("analysis")
def addfile(f,head,rs):
 with (out/f).open('w',encoding='utf-8-sig',newline='')as dst:
  w=csv.writer(dst)
  w.writerow(head.split())
  w.writerows(rs)
def read(f):
 return list(csv.DictReader(f.open(encoding='utf-8-sig')))if f.is_file()else[]
summary=[];zoom=[]
for rnd in sys.argv[1:]:
 for lane in 'AB':
  key=rnd+'-'+lane
  z=json.loads((out/(key+'-score.json')).read_text())
  offset=z['start_mono']
  timeline=read(out/(key+'-timeline.csv'))
  gates=read(out/(key+'-busy.csv'))
  writers=[];readers=[]
  for r in timeline:
   if r['source']=='locks':
    for path,mode,pid,proc,cmd,waiting in ast.literal_eval(r['detail']):
     if path=='/var/run/fw4.lock' and not waiting and 'passwall-path-sync.uc'in cmd:
      if mode=='WRITE':writers.append(float(r['t']))
      if mode=='READ':readers.append(float(r['t']))
  for b in gates:
   t=float(b['time']);f=b['gate']
   here=next(r for r in timeline if r['source']==f and abs(t-float(r['t']))<0.0002 and (json.loads(r['detail']).get('lease_write')or{}).get('result')=='busy')
   w=json.loads(here['detail'])['lease_write']
   dur=w.get('lock_wait_ms')
   unique=f=='fast.json'
   k=sum(t-.5<=p<=t for p in writers)
   summary.append([key,here['stage'],t,{'fast.json':'服务','heartbeat.json':'心跳','status.json':'主'}[f],dur,k,w.get('revocation'),b['next_result'],b['elapsed_ms'],b['reported_wait_ms'],sum(t-.5<=p<=t for p in readers)])
   if not unique:continue
   for r in timeline:
    x=float(r['t']);d=r['detail']
    if not t-6<x<t+1.0:continue
    if r['source']=='nft' and ('service_ifaces'in d or 'psw_black'in d):
     zoom.append([key,t,x,'nft',d])
    if x<t-0.65:continue
    if r['source']=='locks':
     for path,mode,pid,proc,cmd,waiting in ast.literal_eval(d):
      if path=='/var/run/fw4.lock' and not waiting:
       zoom.append([key,t,x,'/proc/locks','fw4.lock '+mode+' PID '+pid+' '+' '.join(cmd)])
    elif r['source']==f:
     s=json.loads(d);v=s.get('lease_write')or{}
     zoom.append([key,t,x,f,'gate_pending='+str(s.get('gate_pending'))+' last_result='+str(v.get('result'))+' wait_ms='+str(v.get('lock_wait_ms'))+' revocation='+str(v.get('revocation'))])
addfile('续期忙记录.csv','轮次机位 阶段 记录时刻秒 许可 报忙时记录的等锁毫秒 记录前半秒内同步进程持写锁样本数 撤回操作 后续结果 距后续结果毫秒 后续写入记录的等锁毫秒 记录前半秒内同步进程持读锁样本数',sorted(summary,key=lambda r:(r[0],r[2])))
addfile('服务续期现场.csv','轮次机位 报忙时刻秒 记录时刻秒 来源 内容',zoom)
print(len(summary),'busy,',sum(x[5]>0 for x in summary),'have path sync writer samples within previous 0.5s,',sum(x[7]=='applied' for x in summary),'followed by applied')
