if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def peer7():
 checks=[];cycles=[];summ=[];send=[];review=[]
 for i in sorted(files):
  r,c,d,b=load(i)
  if c['scenario']!='bootpair' or c['result']!='executed':continue
  pd=r/'peer/evidence'
  src=lambda f:list(lines(pd/(f+'.jsonl')))
  mode=c['args'][0]
  panel=[m['version']for m in src('milestones')if m['step']=='panel:ready']
  assert panel==['3.12.0']
  for check in src('checks'):
   checks.append([i,mode,check['key'],check['result'],simple(check['seen']),simple(check['want'])])
   if check['result']!='ok':review.append(check['key'])
  hits=defaultdict(list)
  for a in src('arrivals'):hits[a['tag']].append(a)
  prior=None;var=[];init=next(y['paths']for y in src('samples') if y['key']=='healthy1')
  for g in src('samples'):
   seen=[]
   for t in g['probes']:
    v=hits[t['tag']];seen.append(path(t,v[0]if v else None))
   cycles.append([i,mode,g['key'],round(g['t'],4),' '.join(g['paths']),' '.join(seen),g['paths']==seen])
   if g['paths']!=seen:review.append([i,g['key']])
  excluded=0;shifted=0
  for g in src('sent'):
   paths=[]
   for p in g['probes']:
    seen=hits[p['tag']];q=path(p,seen[0]if seen else None);paths.append(q)
    idx=len(paths)-1
    if init[idx]=='proxy'and 'direct'in q:shifted+=1
    send.append([i,round(g['start'],4),p['tag'],q,len(seen),p['echo'],p['version'],p['proto'],init[idx]])
   if paths!=prior:var.append((round(g['start'],3),paths));prior=paths
  if mode!='swap':
   assert read(d.parent/'bootid-next.txt').strip()and read(d.parent/'bootid-next.txt')!=read(d.parent/'bootid.txt')
  keep=[p for p in src('arrivals')if p['tag'].startswith('QA2-keep')];held=sum(p['source'] in direct for p in keep)
  summ.append([i,mode,c['fw'],c['client'],panel[0],len(src('sent')),shifted,len(keep),held,json.dumps(var,separators=(',',':'))])
  print(i,mode,len(src('sent')),shifted,str(var)[:460])
 sheet('peer-checks.csv','编号 模式 核对项 结果 实测 预期',checks)
 sheet('peer-samples.csv','编号 模式 采样 秒 运行时路径 完整记录路径 一致',cycles)
 sheet('peer-probes.csv','编号 秒 标记 观测 抵达数 回包 IP 协议 健康基线',send)
 sheet('peer.csv','编号 模式 固件 客户端 3x-ui 连续探测组 与代理基线不同的直连数 长连接抵达 长连接直达 转换摘要',summ)
 print('peer-checks',len(checks),'reviews',review,'sample groups',len(cycles))
if __name__=='__main__':peer7()

