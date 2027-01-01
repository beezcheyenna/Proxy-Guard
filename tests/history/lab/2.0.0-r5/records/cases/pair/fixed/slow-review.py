"""Report the optional post-window scheduling delay separately from natural traffic."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,csv,json,collections,runpy
from pathlib import Path as P
from score import route,write
stage=sys.argv[1];sys.argv=sys.argv[:1]
inspect=runpy.run_path('check-packets.py')['inspect']
out=P('analysis')
def read(n):
 with (d/(n+'.jsonl')).open()as f:return [json.loads(v) for v in f if v.strip()]
def save(n,h,items):
 with (out/(stage+'-'+n+'.csv')).open('w',encoding='utf-8-sig',newline='')as f:
  w=csv.writer(f);w.writerow(h.split());w.writerows(items)
def t(x):return round(x-a,4) if x is not None else None
rows=[];facts=[];signals=[];changes=[];locks=[]
for lane in 'AB':
 label=stage+'-'+lane;d=P('runs')/label/'is24/evidence'
 z=json.load((out/(label+'-score.json')).open());version=z['version']
 marks={v['step']:v for v in read('milestones')}
 a,b=[marks[k]['t'] for k in ('slow:begin','slow:end')]
 assert a>=z['end_mono']
 inject=read('slow-inject')
 e={v['step']:v for v in inject}
 lo=e.get('stop-sent',{}).get('stamp');hi=e.get('resume-sent',{}).get('stamp')
 pid=e.get('stop-sent',{}).get('pid');typ=e.get('stop-sent',{}).get('mode')
 held=e.get('paused',{}).get('held')or{}
 good=bool(e['outcome']['verified_pause']and lo and hi and hi-lo>=6.90 and typ in ['READ','WRITE'] and held['fw4'][0]==typ and held['split'][0]=='WRITE')
 release=e.get('lock-release-observed',{}).get('t')
 def section(x,y):
  if not lo or not hi:return '未暂停'
  if y<lo:return '暂停前'
  if x>=lo and y<=hi:return '暂停中'
  if x>=hi:return '恢复后'
  return '跨边界'
 for v in inject:signals.append([label,version,v['step'],t(v.get('stamp',v['t'])),v.get('pid'),v.get('mode'),json.dumps(v,ensure_ascii=False)])
 counts=collections.Counter()
 for x in read('locks'):
  if not a<=x['t']<=b:continue
  fs=[v for v in x['holders']if not v[5] and v[0]=='/var/run/fw4.lock']
  ss=[v for v in x['holders']if not v[5] and v[0]=='/var/lock/proxy-guard-split.lock' and v[1]=='WRITE']
  for v in fs:
   if 'passwall-path-sync.uc'not in v[4]:continue
   same=any(o[2]==v[2]for o in ss)
   shared=[h[3]for h in fs if h[1]=='READ'and h[2]!=v[2]]
   mid=section(x['clock'],x['t'])
   locks.append([label,t(x['clock']),t(x['t']),mid,v[2],v[1],same,','.join(shared)])
   if mid=='暂停中'and str(pid)==v[2]and same and v[1]==typ:
    counts['dual_samples']+=1;counts['with_readers']+=bool(shared)
 receipts=collections.defaultdict(list)
 for x in read('arrivals'):
  if x['tag'].startswith('QA2-slow'):receipts[x['tag']].append(x)
 tags=set();by=collections.defaultdict(collections.Counter)
 for g in read('slow-sent'):
  samples=g['probes'];assert len(samples)==4
  p=section(min(x['t0']for x in samples),max(x['t1']for x in samples))
  for r in samples:
   tag=r['tag'];assert tag not in tags;tags.add(tag)
   got=receipts.get(tag,[]);expected='proxy'if r['version']=='4'else'direct'
   path=route(got[0]['source'])if got else None
   bad=any(route(v['source'])!=expected for v in got)
   rows.append([label,version,p,g['n'],tag,t(r['t0']),t(r['t1']),t(got[0]['t'])if got else'',len(got),int(r['echo']),path,expected,int(bad)])
   for c in [by['all'],by[p]]:
    c['sent']+=1;c['missing']+=not bool(got);c['no_echo']+=not r['echo'];c['wrong_path']+=bad
 assert not (set(receipts)-tags)
 kernel=[r for r in read('kernel')if a<=r['start']and r['t']<=b]
 for r in kernel:
  for k in ('healthy_ifaces','service_ifaces','heartbeat_ifaces'):
   if 'br-lan' not in r['ifaces'].get(k,[]):counts[k+'_missing']+=1
  changes.append([label,t(r['t']),'kernel',section(r['start'],r['t']),json.dumps([r['ifaces'],r.get('leases'),r.get('drops')],ensure_ascii=False)])
 for r in read('state-history'):
  f=r['name'];l=(r.get('delta')or{}).get('lease_write')
  if not l or not a<=r['t']<b or f not in ('fast.json','heartbeat.json','status.json'):continue
  counts[f+'/'+l.get('result','unknown')]+=1
  changes.append([label,t(r['t']),f,section(r['t'],r['t']),json.dumps(l)])
 for r in read('ping'):
  if a<=r['start'] and r['t']<=b:
   counts[r['target']+'_sent']+=1;counts[r['target']+'_lost']+=not r['ok']
 for r in read('nft-event'):
  if a<=r['t']<b and ' inet proxy_guard 'in r['text'] and '_ifaces'in r['text']:changes.append([label,t(r['t']),'nft',section(r['t'],r['t']),r['text']])
 for r in read('https'):
  if a<=r['t']<b and r['host']=='hb.pghb.app':counts['HTTP'+str(r['status'])]+=1
 pcaps={}
 for f in ('lqa','wqa'):
  pcaps[f]=inspect(d/(f+'.pcap'),marks['slow:begin']['wall'],marks['slow:end']['wall'])
 facts.append(dict(run=label,version=version,seconds=t(b),verified=good,signal_sent=bool(lo),mode=typ,pid=pid,sent_at=t(lo),resume_at=t(hi),pause_s=round(hi-lo,4)if hi and lo else None,release_observed=t(release),independent_backup='guardian-resume'in e,error=e.get('error') or e.get('skipped'),counts=counts,probes=by,pcap=pcaps))
 print(label,'verified',good,typ,'released',t(release),'traffic',dict(by['all']),'locks',dict(counts))
write(stage+'-slow.json',facts)
save('慢核验事件','轮次 版本 事件 秒 PID fw4模式 观测',signals)
save('慢核验收发','轮次 版本 阶段 组号 标记 发送秒 完成秒 抵达秒 到达数 应答 首个路径 预期路径 路径不符',rows)
save('慢核验许可','轮次 秒 来源 阶段 观测',sorted(changes,key=lambda r:(r[0],r[1])))
save('慢核验锁','轮次 采锁开始秒 采锁完成秒 阶段 PID fw4锁 同持split写锁 同时持读锁的其他进程',locks)
