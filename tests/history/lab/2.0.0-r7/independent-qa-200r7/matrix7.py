if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def assess():
 out=[];flags=[];picks={};allcodes=set()
 for row in data(P('report/results.json')):
  if row['scenario']!='cycle' or row['result']=='in-progress':continue
  i=row['code'];r,c,d,b=load(i);selected={}
  gs=list(lines(d/'samples.jsonl'));pre=[g for g in gs if re.match(r'^pre[0-9]+$',g['key'])]
  order=[a+str(j)for a in ('healthy','failure','restore','off')for j in range(2)]
  got=defaultdict(list)
  for z in lines(d/'arrivals.jsonl'):got[z['tag']].append(z)
  ports=['4tcp','4udp','6tcp','6udp']
  ok=bool(row.get('cycle_pass')and len(pre)>=2 and pre[-1]['paths']==pre[-2]['paths'] and row.get('panel')==['3.12.0'])
  if pre:ref=pre[-1]['paths']
  else:ref=[]
  ns=Counter();pairs=set()
  for g in gs:
   if g['key']not in order:continue
   grp=g['key'][:-1];isblock=grp=='failure';ps=g['probes'];dirs=[]
   for p in ps:
    tag=p['tag'];port=str(p['version'])+p['proto']
    if tag in pairs:ok=False
    pairs.add(tag)
    hits=got[tag];dirs.append(path(p,hits[0]if hits else None))
    if isblock:
     if hits or p['echo']:ok=False
     else:ns['silent']+=1
    else:
     if not hits or not p['echo']:ok=False
     else:ns[grp]+=1
     if len(hits)>1:ns['duplicates']+=len(hits)-1
   if dirs!=(['silent']*4 if isblock else ref)or ports!=[str(p['version'])+p['proto']for p in ps]:ok=False
   selected[g['key']]=dirs
  ok=ok and list(selected)==order and len(pairs)==32
  if not ok or row.get('errors')or row.get('timing_flag'):flags.append([i,ok,'timing'if row.get('timing_flag')else'',row.get('errors'),row.get('review')])
  extra=' '.join(row['args'])
  if not extra or extra=='vless tcp':key=(c['fw'],c['client'])
  else:key=(c['fw'],c['client'],extra)
  allcodes.add(key)
  if ok:picks[key]=i
  out.append([i,c['fw'],c['client'],extra,' '.join(ref),len(pairs),ns['healthy'],ns['silent'],ns['restore'],ns['off'],ns['duplicates'],ok,' '.join(row['panel']),simple(row['link']),simple(row['env']),str(r)])
 sheet('matrix.csv','编号 系统 客户端 参数 基线IPv4TCP_UDP及IPv6TCP_UDP 独立编号 健康回包 故障无抵达且无回包 恢复回包 关闭后回包 额外副本 一致 3x-ui 连接 组件 目录',out)
 print('cycles',len(out),'satisfied',sum(int(x[-5])for x in out),'configs',len(picks),'base',sum(len(k)==2 for k in picks),'review',str(flags)[:410])
 print('missing',[k for k in allcodes if k not in picks][:6])
 print('paths',Counter(tuple(x[4].split())for x in out if x[-5]))
 return out
if __name__=='__main__':assess()

