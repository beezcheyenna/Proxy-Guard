if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def stamp(u):return datetime.fromisoformat(u['t'].replace('Z','+00:00')).timestamp()
def digest():
 desks=[];apis=[];mobile=[];slim=[];wizard=[]
 for i in files:
  r,c,d,b=load(i)
  if c['result']!='executed' or not c['scenario'].startswith('ui'):continue
  s=c['scenario'];u=list(lines(b/'ui.jsonl'));marks=list(lines(d/'milestones.jsonl'))
  for x in u:
   key=x['id']
   if key.startswith('mobile.')and key.endswith('.overflow'):mobile.append([i,c['fw'],c['args'][0],*key.split('.')[1:3],*x['detail'][2:]])
   if key.startswith('measure.'):
    v=x['value'];slim.append([i,key,v['width'],v['doc'],v['maxX'],simple(v['controls']),simple(v['beyond'])])
   if s=='ui-live'and key.startswith(('wizard.finish.','state.after','state.sample')):wizard.append([i,c['fw'],*c['args'],x['t'],key,x['value'],x.get('expected','')])
  if s=='ui-api':
   t0=next((x['wall']-x['t']for x in marks if x['step']=='api:wire'),None)
   if t0==None:continue
   times={x['id'].split('.')[1]:stamp(x)-t0 for x in u if x['id'].startswith('api.') and x['id'].endswith('.state')}
   allpkts=[p for g in lines(d/'sent.jsonl')for p in g['probes']]
   arrivals={p['tag']for p in lines(d/'arrivals.jsonl')}
   for action,start,end,target in [('before',None,'first',True),('hold1','first','cancelone',False),('hold2','cancelone','cancelother',False),('free','cancelother','default',True),('short','default','+10',False),('after','+15',None,True)]:
    left=times[start]+3 if start and not start.startswith('+')else times['default']+int(start)if start else -1
    right=times[end]-2 if end and not end.startswith('+')else times['default']+int(end)if end else 1e9
    packets=[p for p in allpkts if left<=p['t0']<=right]
    arr=sum(p['tag']in arrivals for p in packets);ok=sum(p['echo']for p in packets);n=len(packets)
    apis.append([i,c['fw'],action,round(left,2)if start else '',round(right,2)if end else '',target,n,arr,ok,n>0 and arr==ok==(n if target else 0)])
  elif s=='ui-board':
   events={m['step']:m['real']for m in marks if 'real'in m}
   if 'ui-outage' not in events or 'ui-recover'not in events:continue
   last={};prev=''
   for x in u:
    if x['id']=='rpc-state':last=x;continue
    if not x['id'].startswith('panel.'):continue
    heading,rows=x['value'];lastv=last.get('value')or{}
    recent=rows[1][1]if len(rows)>1 else ''
    web=next((row[1] for row in rows if row[0]in ('HTTPS connectivity checks','HTTPS 连通性检测')),'')
    state='allowing' if heading in ('Internet access allowed','已允许联网')else 'blocked'if heading in ('Internet access blocked','外网已阻断')else 'other'
    dt=stamp(x);seen=lastv.get('enforcement')
    lag=round(dt-stamp(last),3) if last else ''
    a=dt-events['ui-outage'];b1=dt-events['ui-recover']
    band='baseline' if a<0 else 'during' if b1<0 else 'after'
    desks.append([i,x['id'],x['t'],band,round(a,2),round(b1,2),heading,recent,web,lag,seen,lastv.get('checkedOK'),lastv.get('phase'),simple(lastv.get('blocks')),seen==state])
    if i in sys.argv and (state,seen)!=prev:print(i,x['id'],round(a,2),round(b1,2),heading,seen,lag,recent[:48])
    prev=(state,seen)
 sheet('board.csv','编号 帧 UTC 阶段 故障开始后秒 故障结束后秒 标题 最近检查 HTTPS 最近响应距采样秒 上次响应状态 检测结果 阶段码 阻断原因 与最近响应相符',desks)
 sheet('api.csv','编号 固件 时段 起秒 止秒 预期放行 有标记探测 抵达 及时回包 符合',apis)
 sheet('mobile.csv','编号 固件 语言 视口 设置页 可用宽度 文档宽度 超出控件',mobile)
 sheet('narrow.csv','编号 探测 可用宽度 文档宽度 可横移像素 超出控件 具体元素',slim)
 sheet('wizard.csv','编号 固件 选择 UTC 采样 观测 预期',wizard)
 print('api',len(apis),'different',[q for q in apis if not q[-1]][:6])
 print('board',len(desks),'different',[(q[0],q[1])for q in desks if not q[-1]][:13], 'mobile',len(mobile),'extra',[(q[0],q[4],q[6]-q[5])for q in mobile if q[6]>q[5]])
if __name__=='__main__':digest()

