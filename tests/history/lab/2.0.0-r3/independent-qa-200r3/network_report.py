if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from catalog import *
from datetime import datetime, timezone
def platform(x):
 return fws[x['fw']]+' · '+clients.get(x['client'],x['client'])
def linke(x,what,title):return item(x,what+'.jsonl',title)
def allmiss(g):return not any(q['echo'] for q in g['probes'])
def flowtests(cases):
 rows=[]
 for x in cases:
  if x['scene']not in ('textoff','textweb','textbad','textmanual','textgood')or x['outcome']!='executed':continue
  fl=[a for a in evidence(x,'milestones')if a['step']=='fixture:response']
  sent,rs,starts=evidence(x,'sent'),evidence(x,'text-checks'),evidence(x,'https-begin')
  assert len(fl)%2==0
  for i in range(0,len(fl),2):
   trigger=fl[i]['t'];cut=fl[i+1]['t']
   sample=[r for r in sent if r['start']>=trigger+5 and r['t']<cut]
   checks=[v for v in rs if v['trial']==i//2]
   calls=[s for s in starts if trigger<=s['t']<cut and s['host'] in ('hb.pghb.app','one.test','two.test')]
   errs=sum(v['status']not in (200,204) or v['delay']>0 for v in calls)
   seen=[r for r in checks if r['status']=='blocked']
   baseline={'textoff':'不启用出口校验','textgood':'仅主查询超时','textmanual':'未监控客户端服务','textbad':'官方 HTTPS','textweb':'第三方 HTTPS'}[x['scene']]
   hold=[z for z in sample if allmiss(z)]
   arrivals={v['tag']for v in evidence(x,'arrivals')}
   missed=[r for r in sample if all(v['tag']not in arrivals for v in r['probes'])]
   resumed=next((z['seen']for z in evidence(x,'checks')if z['key']=='trial'+str(i//2)+'-resume.verdict'),'')
   rows.append({'case':key(x),'system':platform(x),'check':baseline,'limit':(2 if 'short'in x['args']else 4),'trial':i//2+1,'duration_s':round(cut-trigger,1),'first_block_s':round(seen[0]['elapsed'],1)if seen else None,'blocked_samples':len(seen),'groups':len(sample),'silent':len(hold),'no_arrival':len(missed),'first_timeout':round(hold[0]['start']-trigger,2)if hold else None,'last_timeout':round(hold[-1]['start']-trigger,2)if hold else None,'pending':sum(bool(z['mismatch'])for z in checks),'control_http':len(calls),'control_fail':errs,'restored':resumed,'run':x['run']})
 return rows
def pairdata(x):
 sent=evidence(x,'sent',True)
 rec={z['tag']:z for z in evidence(x,'arrivals',True)}
 events=evidence(x,'milestones',True)
 reboot=x['args'][0]=='outage'
 valid=['proxy','proxy']+(['direct','direct']if x['client'].startswith('pw')else['proxy','proxy'])
 mismatches=[];silence=0;allgood=0;mixed=0
 for sample in sent:
  got=[]
  for z in sample['probes']:
   rx=rec.get(z['tag']);path=None
   if rx is not None:path='direct'if rx['source']in['10.77.0.2','10.88.0.1','fd77:88::2'] else 'proxy'
   got.append(path)
   if path and path!=valid[len(got)-1]:mismatches.append(dict(n=sample['n'],tag=z['tag'],t=rx['t'],path=path))
  n=sum(bool(z)for z in got)
  if not n:silence+=1
  elif n==4:allgood+=1
  else:mixed+=1
 d={'run':x['run'],'case':key(x),'scene':x['args'][0],'groups':len(sent),'all_arrive':allgood,'partial':mixed,'silent':silence,'mismatches':mismatches}
 if reboot:
  fault,end=[z['t']for z in events if z['step']=='fixture:response']
  d.update(fault=fault,restore=end,during=sum(fault<=r['t']<end for tag,r in rec.items()if tag.startswith('QA2-run')),first_arrival=min((r['t']for k,r in rec.items()if k.startswith('QA2-run')),default=None))
 return d
def represent(cases,series):
 q=flowtests(cases)
 dump(out/'exit-check.json',q)
 original=[x for x in cases if x['scene']=='bootpair' and x['outcome']=='executed']
 paired=[pairdata(x)for x in original]
 dump(out/'pairs.json',paired)
 refs={x['run']:x for x in cases}
 details=[]
 for z in series:
  x=refs[z['run']]
  if x['scene']not in ('house','watch','houseweb','observe','interval')or not z.get('trace'):continue
  if x['group']=='home2':continue
  t=z['trace']
  visits=z.get('natural',{}).get('visits',{})
  http=visits.get('204','—')
  rtl=t.get('rtt_ms',{})
  labels={'house':'模拟日常 · 官方','houseweb':'模拟日常 · 第三方','watch':'稳定联网','observe':'日志与资源开关','interval':'在线修改检测间隔'}
  profile=x['profile'] if x['profile']!='release'else '1.0.2 正式版'
  details.append([xref(x),profile,labels[x['scene']]+(' · 自定义 DNS'if 'dyn'in x['args']else''),round(t['ended']-t['began']),t['groups'],t['without_receipt'],t['arrived_without_echo'],t['warm_bad'],http,rtl.get('p95','—')])
 matrix=tbl(['编号','版本','条件','约秒','四路组','未达包','到达未回包','长连接异常样本','页面 204','P95 毫秒'],details)
 labels=[]
 for v in q:
  x=refs[v['run']]
  labels.append([xref(x),v['system'],v['check'],v['limit'],v['trial'],v['first_block_s']or '未观测',str(v['silent'])+'/'+str(v['groups']),v['no_arrival'],str(v['control_http']-v['control_fail'])+'/'+str(v['control_http']),v['restored']])
 exits=tbl(['编号','系统','条件','超时秒','轮次','首次采到阻断秒数','四路均未及时回应','四路均未抵达','HTTPS 成功','恢复后'],labels)
 pairs=tbl(['编号','环境','事件','四路组','全到','部分到','全未到','实到路径不符的包数'],[[xref(refs[z['run']]),platform(refs[z['run']]),z['scene'],z['groups'],z['all_arrive'],z['partial'],z['silent'],len(z['mismatches'])]for z in paired])
 api=[]
 for z in series:
  if not z.get('wire_api'):continue
  x=refs[z['run']];read=z['wire_api']
  arr=[]
  for phase in ('start','held','secondstill','afterchange','released','timed','expired'):
   data=read.get('api.'+phase+'.state')
   arr.append(str(data[2])+'/'+str(data[1]) if data and data[1]else '—')
  api.append([xref(x),platform(x),*arr])
 apitbl=tbl(['编号','环境','请求前','首条阻断','取消一条','换标识后','取消全部','计时中','自动结束'],api)
 return matrix,exits,pairs,apitbl

