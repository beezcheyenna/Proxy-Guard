if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from streams import *
def transition(x):
 st=evidence(x,'milestones')
 marks=[z for z in st if z['step'].startswith('case:')or z['step'].startswith('natural:')]
 tx=evidence(x,'sent');rx={j['tag']:j for j in evidence(x,'arrivals')}
 stamps=evidence(x,'file-events')
 counts=[]
 for u,v in zip(marks,marks[1:]):
  a,b=u['t'],v['t']
  def selected(r):return a<=r.get('start',r.get('t0',r['t'])) and r.get('t1',r['t'])<b
  sent=[w for q in tx for w in q['probes'] if a<=w['t0']and w['t1']<b]
  seen=[w for w in sent if w['tag']in rx]
  direct4=[w['tag']for w in seen if w['version']=='4'and rx[w['tag']]['source'] in direct]
  msgs=[s['value'] for s in stamps if s['name']=='status.json' and selected(s)]
  ips={}
  for ip in ('wan4','wan6','gateway4','gateway6'):
   pings=[j for j in evidence(x,'ping')if selected(j)and j['target']==ip]
   ips[ip]=str(sum(not j['ok'] for j in pings))+'/'+str(len(pings))
  active=[j for j in evidence(x,'keep') if selected(j)and j.get('tag')in rx]
  first_rx=min((rx[w['tag']]['t'] for w in seen),default=None)
  counts.append(dict(run=x['run'],id=key(x),phase=u['step'],next=v['step'],begin=a,end=b,elapsed=round(b-a,3),tx=len(sent),rx=len(seen),replied=sum(z['echo']for z in seen),early=min((w['t0']for w in seen),default=None),first_rx=first_rx,direct4=direct4,keep_ok=sum(z.get('ok',False)for z in active),**ips,states=dict(Counter(s.get('enforcement')for s in msgs)),reasons=dict(Counter(s.get('reason')for s in msgs))))
 return counts
def record_extra(a):
 daily=[]
 for x in a:
  if x['outcome']!='executed':continue
  if 'transitions'in x['args']:daily+=transition(x)
 dump(out/'transition.json',daily)
 if daily:
  sheet('transition.csv',list(daily[0]),[list(n.values()) for n in daily])
 text=flowtests(a)
 dump(out/'exit-check.json',text)
 pairs=[pairdata(x)for x in a if x['scene']=='bootpair'and x['outcome']=='executed']
 dump(out/'pairs.json',pairs)
 events=[]
 for x in a:
  if x['outcome']!='executed':continue
  if any(n['step']=='natural:start'for n in evidence(x,'milestones'))and any(n['step']=='natural:end'for n in evidence(x,'milestones')):
   events.extend(timeline(x))
 sheet('passwall-timeline.csv',['编号','相对秒数','开机秒数','等待结束秒数','来源','事件','值'],events)
 entries=[]
 for x in a:
  if x['outcome']=='in-progress':continue
  for source in (False,True):
   rec={z['tag']:z for z in evidence(x,'arrivals',source)}
   checks={z['key']:z for z in evidence(x,'checks',source)}
   for j in evidence(x,'samples',source):
    if not j.get('probes')or not j.get('key'):continue
    for r in j['probes']:
     f=rec.get(r['tag'])
     entries.append([key(x),x['run'],source,j['key'],r['tag'],r['t0'],r['t1'],int(r['echo']),int(bool(f)),f['t']if f else '',f['source']if f else ''])
 sheet('all-samples.csv',['轮次','目录','独立对端','阶段','标记','发送','结束','回应','到达','到达时间','来源'],entries)
 return daily,text,pairs
if __name__=='__main__':
 daily,tu,boot=record_extra(collect())
 print(len(daily),len(tu),len(boot))
