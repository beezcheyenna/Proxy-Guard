if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from passwall_report import *
direct={'10.77.0.2','10.88.0.1','fd77:88::2','10.77.0.60','fd77:88::60'}
def inspect_stream(x,peer=False):
 p,d,b=row(x)
 if peer:d=p/'peer/evidence'
 read=lambda k:lines(d/(k+'.jsonl'))
 st=read('milestones')
 def when(step,fallback):return next((r['t']for r in st if r['step']==step),fallback)
 raw=read('sent')
 if not raw:return
 start=when('natural:start',raw[0]['start']-.1);end=when('natural:end',raw[-1]['t']+.1)
 receipts=collections.defaultdict(list)
 for i in read('arrivals'):receipts[i['tag']].append(i)
 def window(k):return [i for i in read(k) if start<=i.get('start',i.get('t0',i['t']))and i['t']<=end]
 def path(tag):
  return ('direct'if receipts[tag][0]['source']in direct else'proxy')if receipts[tag]else 'none'
 paths=next((n['paths']for n in st if n['step']=='calibrated'),None)
 if peer:paths=['proxy','proxy']+(['direct','direct'] if x['client'].startswith('pw')else ['proxy','proxy'])
 tx=window('sent');counts=Counter();anomalies=[];keep=window('keep');seen=set()
 for g in tx:
  for j,r in enumerate(g['probes']):
   tag=r['tag'];mode=path(tag);match=paths is None or mode==paths[j]
   group=r['version']+r['proto']
   counts['tx']+=1; counts[group+'-'+mode]+=1
   if r['echo']:counts['echo']+=1
   if receipts[tag]:
    counts['arrivals']+=1
    if not match:counts['wrong_path']+=1
    if not r['echo']:counts['arrived_no_echo']+=1
   if not r['echo'] or not match:
    anomalies.append([r['t0'],r['t1'],tag,mode,r['echo'],receipts[tag][0]['t']if receipts[tag]else None])
 for k in keep:
  tag=k.get('tag','QA2-keep-'+str(k.get('n')))
  if k.get('n')==0 or tag in seen:
   counts['reconnect']+=1
   continue
  seen.add(tag)
  counts['keep']+=1
  if k.get('ok'):counts['keep_ok']+=1
  if receipts[tag]:counts['keep_seen']+=1
  if path(tag)=='direct' and paths and paths[0]=='proxy':counts['keep_direct']+=1
  if not k.get('ok'):
   anomalies.append([k.get('t0'),k['t'],tag,path(tag),False,receipts[tag][0]['t'] if receipts[tag]else None])
   if receipts[tag]:counts['late_keep']+=1
 gaps=[z['gap']for z in window('timing')]
 gaps.extend(v['start']-u['start']for u,v in zip(tx,tx[1:]))
 times=[r['t']for r in window('kernel')]
 visits=Counter(str(z.get('code')or z.get('err'))for z in window('visits'))
 pages=window('ping');pings={}
 for label in ['gateway4','gateway6','wan4','wan6']:
  c=[v for v in pages if v['target']==label]
  if c:pings[label]=[sum(not v['ok']for v in c),len(c)]
 return dict(id=key(x),case=x['run'],fw=x['fw'],client=x['client'],scene=x['scene'],args=x['args'],peer=peer,start=start,end=end,seconds=round(end-start,3),paths=paths,groups=len(tx),counts=counts,ping=pings,pages=visits,anomalies=anomalies,max_kernel_spacing=round(max([t-u for u,t in zip(times,times[1:])]or[0]),3),max_sampler_pause=round(max([z['gap']for z in window('timing')]or[0]),3),max_probe_spacing=round(max(gaps or [0]),3))
def save_streams(a):
 v=[]
 for x in sorted(a,key=key):
  if x['outcome']=='in-progress':continue
  for peer in (False,True):
   i=inspect_stream(x,peer)
   if i:v.append(i)
 dump(out/'streams.json',v)
 fields=['tx','echo','arrivals','wrong_path','arrived_no_echo','keep','keep_ok','keep_seen','late_keep','reconnect','keep_direct']
 sheet('streams.csv',['编号','目录','场景','秒数','发送','回包','抵达','路径不符','到达无回包','长连接编号','长连接成功','长连接抵达','长连接已到但超时','重连未完成','长连接错误直连','状态采样停顿秒','内核采样间隔秒','访问','丢包数和样本数'],[[r['id'],r['case'],r['scene'],r['seconds'],*(r['counts'].get(f,0)for f in fields),r['max_sampler_pause'],r['max_kernel_spacing'],str(r['pages']),str(r['ping'])]for r in v])
 return v
def simple(i):
 c=i['counts']
 return (i['id'],i['scene'],i['fw'],i['client'],'echo/tx',c.get('echo',0),c.get('tx',0),'rx',c.get('arrivals',0),'wrong',c.get('wrong_path',0),'keep lost',c.get('keep',0)-c.get('keep_ok',0),'late',c.get('late_keep',0),'reconnect',c.get('reconnect',0),'pauses',i['max_sampler_pause'],'pages',i['pages'],'ping',list(i['ping'].values()))
if __name__=='__main__':
 for r in save_streams(collect()):print(*simple(r))

