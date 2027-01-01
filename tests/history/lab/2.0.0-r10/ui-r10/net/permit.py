"""Correlate read-only kernel events, rule counters, service responses and flow results."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import collections as C,csv,json,re,sys
from review import rows,read
A=json.loads(read(P('net/analysis.json')))
R=json.loads(read(P('net/reload.json')))
out={}
def sheet(path,heads):
 f=P(path).open('w',encoding='utf-8-sig',newline='')
 w=csv.writer(f);w.writerow(heads);return f,w
kf,kw=sheet('net/内核许可.csv',['轮次','开始秒','读完秒','插件表','service_ifaces','heartbeat_ifaces','healthy_ifaces','services 入向丢包','services 回复丢包','permit 丢包','official_https 丢包','其他丢包','注记'])
nf,nw=sheet('net/规则事件.csv',['轮次','观测时间秒','数据源','事件','集合或规则','原始记录'])
pf,pw=sheet('net/重载期间检测.csv',['轮次','相对秒','观测','状态或方向','许可秒','其他'])
for n in ['net-D','net-D2','net-E','net-H']:
 if n not in A or A[n]['status']!='executed':continue
 a=A[n];d=P(a['path'])/'is24/evidence';ma={x['step']:x['t'] for x in rows(d,'milestones')}
 t0=ma['fw4-reload'];start=ma['fw4-begin'];rel=lambda t:round(t-t0,4)
 end=t0+40
 ordered=[]
 def log(ts,source,kind,name,detail=''):ordered.append([n,rel(ts),source,kind,name,detail])
 poll=[]
 def track(ts,kind,what='',val='',more=''):poll.append([n,rel(ts),kind,what,val,more])
 net=rows(d,'nft-event')
 matched=[r for r in net if start-1.5<=r['t']<=end and ' inet proxy_guard ' in r['text']]
 netlink=rows(d,'events')
 kernel=rows(d,'kernel')
 flows=rows(d,'sent')
 arrival=rows(d,'arrivals')
 pings=rows(d,'ping')
 trans=[z for z in rows(d,'transitions') if z['label']=='after-reload']
 result=out[n]={}
 pre=a['snapshots'][-2]
 statuses=[z['state']for z in rows(d,'snapshots') if z['key'] in ('client-stable','monitor-control','off-control','reloaded-stable')]
 result['config']=[[x.get('enabled'),x.get('mode'),x.get('enforcement')]for x in statuses]
 result['t0']=t0
 result['reload_began']=rel(start)
 uci={k:v for k,v in re.findall(r"option (mode|enabled|boot_guard) '([^']+)'",read(d/'last-guard.uci'))}
 result['saved_uci']=uci
 # core.load_config returns monitor as its internal disabled mode, irrespective of saved UCI mode.
 wanted={'net-E':('0','guard','0'),'net-H':('1','monitor','0')}.get(n,('1','guard','1'))
 result['saved_matches']=(uci.get('enabled'),uci.get('mode'),uci.get('boot_guard'))==wanted
 result['modes_confirmed']=len(statuses)>=2 and all((s.get('enabled'),s.get('mode'),s.get('enforcement'))==({'net-E':(False,'monitor','off'),'net-H':(True,'monitor','off')}.get(n,(True,'guard','allowing'))) for s in statuses[-2:])
 result['observer_errors']=len(rows(d,'observe-err'))
 log(start,'场景','fw4 重载开始','',''); log(t0,'场景','fw4 重载返回','','')
 labels=('service_ifaces','heartbeat_ifaces','healthy_ifaces')
 action=C.defaultdict(list)
 raw=C.defaultdict(list)
 rules=[]
 for x in matched:
  line=x['text'];sec=x['t']
  m=re.match(r'^(add|delete) element inet proxy_guard (\w+_ifaces) ',line)
  if m and m[2] in labels and 'br-lan' in line:
   log(sec,'nft monitor',m[1],m[2],line)
   action[m[2]].append((m[1],sec))
  elif ' rule inet proxy_guard ' in line and 'drop comment "proxy-guard:' in line and line.startswith('add '):
   rule=line.split('"')[1]
   log(sec,'nft monitor','创建规则',rule,line);rules.append((sec,line))
  elif 'table inet proxy_guard ' in line or line.endswith('table inet proxy_guard'):
   log(sec,'nft monitor','表变更','proxy_guard',line)
 for x in netlink:
  sec=x['recv']
  if not start-1.5<=sec<=end or x['table']!='proxy_guard' or x['name']not in labels or x['op']not in (12,14):continue
  name=x['name'];op='add' if x['op']==12 else 'delete'
  raw[name].append((op,sec));log(sec,'netlink',op,name,'批号 '+str(x['batch']))
 def pauses(record):
  ans={}
  for key in labels:
   ans[key]=[]
   pending=None
   for op,t in record[key]:
    if op=='delete':pending=t
    elif pending is not None:
     if t-pending>=.1:ans[key].append([rel(pending),rel(t),round(t-pending,4)])
     pending=None
   if pending is not None:ans[key].append([rel(pending),None,None])
  return ans
 result['nft_pauses']=pauses(action);result['netlink_pauses']=pauses(raw)
 result['new_drop_rules']=[(rel(t),x)for t,x in rules if t>=start]
 result['service_rebuilt_zero']=len([1 for t,x in rules if t>=start and 'proxy-guard:services' in x and 'counter packets 0 ' in x])
 result['passwall_events_during_reload']=dict(C.Counter(r['table']for r in netlink if start<=r['recv']<=end and r['table'].startswith('passwall')))
 def parse(item):
  c=C.Counter()
  for line in item['drops']:
   m=re.search(r'counter packets (\d+).* drop comment "proxy-guard:([^"]+)"',line)
   if m:
    rule=m[2]
    if rule=='services':rule+='-in' if 'iifname' in line else '-reply'
    elif rule not in ('permit','official_https'):rule='other'
    c[rule]+=int(m[1])
  return [c[k]for k in ('services-in','services-reply','permit','official_https','other')]
 snapshots=[]
 for x in kernel:
  if not start-2<=x['t']<=end:continue
  values=[int(bool(x['ifaces'].get(k))) if k in x['ifaces'] else ''for k in labels]
  counts=parse(x);exists=int(bool(x['ifaces']))
  kw.writerow([n,rel(x['start']),rel(x['t']),exists,*values,*counts,'重载前原规则' if x['t']<start else '重载中' if x['start']<t0 else '命令返回后'])
  if x['start']>=t0:snapshots.append([rel(x['t']),exists,values,counts])
 result['kernel_samples']=len(snapshots)
 result['kernel_presence']=sum(z[1]for z in snapshots)
 result['counters']=dict(zip(['services_in','services_reply','permit','official_https','other'],[max(v)for v in zip(*(s[3]for s in snapshots))]))
 result['first_counters']=next(([s[0],s[3]]for s in snapshots if any(s[3])),None)
 result['kernel_down']={label:[x[0]for x in snapshots if x[2][i]==0]for i,label in enumerate(labels)}
 result['first_rpc_zero']=next((rel(z['t'])for z in trans if z['permit']==0),None)
 result['rpc_first_positive_after_zero']=next((rel(z['t'])for z in trans if result['first_rpc_zero']is not None and rel(z['t'])>result['first_rpc_zero']and (z['permit']or 0)>0),None)
 result['first_permit_cause']=next((rel(z['t']) for z in trans if 'permit'in(z['causes']or [])),None)
 for z in trans:track(z['t'],'RPC '+z['verdict'],'/'.join(z['causes']or []),z['permit'],z['reason'])
 change=[]
 prior={}
 for z in rows(d,'file-events'):
  if not start-1<=z['t']<=end or z['name'] not in ('fast.json','health-result.json','status.json'):continue
  v=z['value'];le=v.get('lease_write')or{}
  state={'phase':v.get('phase'),'pending':v.get('passwall_path_pending'),'holding':v.get('holding'),'waiting':v.get('probe_waiting'),'reason':v.get('reason'),'result':le.get('result',v.get('result')),'revoked':le.get('revocation',v.get('revocation'))}
  if prior.get(z['name'])!=state:
   change.append(dict(t=rel(z['t']),name=z['name'],**state))
   track(z['t'],z['name'],state['result'],'',' '.join(k+'='+str(v)for k,v in state.items() if v is not None and k!='result'))
  prior[z['name']]=state
 result['file_changes']=change
 for z in rows(d,'path-audit'):
  if start-2<=z['t']<=end:track(z['t'],'路径审查','busy='+str(z.get('busy')),'','requested='+str(z.get('requested'))+' match='+str(z.get('match'))+' scope_changed='+str(z.get('scope')!=(z.get('decision')or{}).get('scope_change')))
 for z in rows(d,'https-begin'):
  if start-1<=z['t']<=end:track(z['t'],'模拟服务',z['host'],'',str(z['status']))
 seen={y['tag']:y for y in arrival}
 for z in flows:
  if not start-2<=z['start']<=end:continue
  rcv=[seen[x['tag']]['t'] for x in z['probes']if x['tag'] in seen]
  track(z['start'],'收发组 '+str(z['n']),str(len(rcv))+' 路到站','','首个到站 '+str(rel(min(rcv)))+' 秒'if rcv else '无到站')
 for z in pings:
  if start-1<=z['start']<=end:track(z['start'],'ICMP',z['target'],'','成功'if z['ok']else '无回显')
 result['icmp_failures']=dict(C.Counter(z['target']for z in pings if start<=z['start']<=end and not z['ok']))
 result['icmp_totals']=dict(C.Counter(z['target']for z in pings if start<=z['start']<=end))
 for z in sorted(ordered,key=lambda x:x[1]):nw.writerow(z)
 for z in sorted(poll,key=lambda x:x[1]):pw.writerow(z)
 print(n,result['config'],result['nft_pauses'],result['counters'],result['first_rpc_zero'],result['first_permit_cause'],result['icmp_failures'])
for p in [kf,nf,pf]:p.close()
P('net/permit.json').write_text(json.dumps(out,ensure_ascii=False,indent=1)+'\n')
if '--final'in sys.argv:
 assert set(out)=={'net-D','net-D2','net-E','net-H'}
 assert all(x['kernel_samples']>0 and x['observer_errors']==0 and x['modes_confirmed'] and x['saved_matches'] for x in out.values())
