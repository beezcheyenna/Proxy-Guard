"""Correlate isolated negative controls only. Never count a cross-boundary send as a stable-period sample."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from score import write,route
import sys,json,csv,collections
stage=sys.argv[1]
assert stage.startswith('p2')
out=P('analysis')
def read(n):
 with (d/(n+'.jsonl')).open()as f:return [json.loads(z)for z in f if z.strip()]
def save(name,header,rows):
 with (out/(stage+'-'+name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.writer(f);w.writerow(header.split());w.writerows(rows)
def clock(t):return round(t-base,4)
summary=[];raw=[];index=[];meta=[];allfail=[]
for lane in 'AB':
 run=stage+'-'+lane
 d=P('runs')/run/'is24/evidence'
 score=json.loads((out/(run+'-score.json')).read_text())
 version=score['version'];ms=read('milestones')
 starts={z['step'].split('proof:',1)[1]:z for z in ms if z['step'].startswith('proof:')}
 base=starts['start']['t'];last=starts['end']['t'];assert base>=score['end_mono'] and last>base
 def when(k):return starts[k]['t']
 for tag,v in starts.items():index.append([run,version,tag,clock(v['t']),v['t'],v['wall'],v.get('verdict'),v.get('reason')])
 lock=starts['lock-held'];hlo=lock['t'];hhi=when('fwlock:end');pid=str(lock['pid'])
 snap=[z for z in read('locks') if hlo<=z['t']<hhi and any(path=='/var/run/fw4.lock' and mode=='WRITE' and hpid==pid and not pending for path,mode,hpid,comm,cmd,pending in z['holders'])]
 ks=[v for v in read('kernel') if base<=v['t']<=last]
 service=read('proof-service')
 absent=next((v for v in service if hlo<=v['t']<hhi and v['valid'] and not v['lan']),None)
 https=read('https')
 fail=[x for x in https if when('failure-on')<=x['t']<when('failure-off') and x['host']=='hb.pghb.app'and x['status']==503]
 back=[x for x in https if when('failure-off')<=x['t']<when('healthy503:end') and x['host']=='hb.pghb.app' and x['status']==200]
 bugs=[z['key'] for z in read('checks') if z['key'].startswith('proof.') and z['result']!='ok']
 if not fail or not back:bugs.append('controlled 503/success not observed')
 if not snap or not absent or hhi-hlo<41.9 or starts['lock-released'].get('rc')!=0:bugs.append('no valid exclusive hold confirmation')
 if not any(z['valid'] and z['lan']==False and z['t']-hlo>40 for z in service):bugs.append('no late closure confirmation')
 samples=[s for s in read('samples') if s['key'].startswith('proof-')]
 groups=[dict(n='stream'+str(z['n']),probes=z['probes'])for z in read('fault-sent')]
 groups+=[dict(n=z['key'],probes=z['probes']) for z in samples]
 got=collections.defaultdict(list)
 for v in read('arrivals'):
  if v['tag'].startswith(('QA2-fault','QA2-proof-')):got[v['tag']].append(v)
 phases=['baseline','stopped','restarted','failed503','healthy503','fwlock','lock-restored']
 windows={n:(when(n+':begin'),when(n+':end'))for n in phases}
 block={'stopped','failed503','fwlock'}
 state={n:collections.Counter()for n in phases}
 tags=set()
 for group in sorted(groups,key=lambda g:g['probes'][0]['t0']):
  probes=group['probes'];assert len(probes)==4
  lo=min(x['t0']for x in probes);hi=max(x['t1']for x in probes)
  n=next((name for name,(a,b)in windows.items()if a<=lo and hi<=b),'transition')
  for x in probes:
   tag=x['tag'];assert tag not in tags;tags.add(tag)
   seen=got.get(tag,[]);target='silent'if n in block else ('proxy'if x['version']=='4'else'direct')
   path=route(seen[0]['source']) if seen else 'silent'
   ok=(not seen and not x['echo'])if n in block else bool(seen and x['echo'] and all(route(v['source'])==target for v in seen))
   raw.append([run,version,n,group['n'],tag,clock(x['t0']),clock(x['t1']),int(x['echo']),len(seen),path,target if n!='transition'else'',clock(seen[0]['t'])if seen else'',int(ok)if n!='transition'else''])
   if n=='transition':continue
   c=state[n];c['sent']+=1;c['received']+=bool(seen);c['echo']+=x['echo'];c['diff']+=not ok
   c['separate']+=group['n'].startswith('proof-')
 if set(got)-tags:bugs.append('unaccounted receipts')
 for n,(a,b) in windows.items():
  c=state[n];kv=[z for z in ks if a<=z['start'] and z['t']<=b and z.get('rc_read')]
  in_window=[v for records in got.values() for v in records if a<=v['t']<b]
  if c['sent']<=8 or c['separate']!=8 or c['diff']or not kv:bugs.append(n+' incomplete or mismatched')
  if n in block and in_window:bugs.append(n+' unexpected arrivals within closed interval')
  missing=sum(any(not keys for keys in z['ifaces'].values())for z in kv)
  if n=='fwlock' and (not kv or any('service_ifaces'not in z['ifaces']or z['ifaces']['service_ifaces']for z in kv)):bugs.append('fwlock service mismatch')
  summary.append([run,version,n,'阻断' if n in block else '恢复或健康',clock(a),clock(b),c['sent'],c['received'],c['echo'],c['separate'],c['diff'],len(in_window),len(kv),missing])
 meta.append(dict(run=run,version=version,base=base,actual_seconds=round(last-base,4),status_503=len(fail),status_200_after_503=len(back),exclusive_lock_pid=pid,lock_samples=len(snap),lock_duration_s=round(hhi-hlo,4),service_missing_after_s=round(absent['t']-hlo,4) if absent else None,checks_to_review=bugs))
 allfail.extend(bugs)
save('故障验证','轮次 版本 阶段 预期 开始秒 结束秒 完整落在阶段内的发送标记 对端收到标记 及时回包 其中独立点测标记 不符数 按接收时刻统计含跨界 内核读回次数 内核某集合缺失样本',summary)
save('故障收发明细','轮次 版本 阶段 组别 标签 起始秒 完成秒 应答 收到次数 首个到达路径 预期路径 首个到达秒 符合',raw)
save('故障时间线','轮次 版本 节点 距故障测试开始秒 开机秒 墙钟秒 状态 原因',index)
write(stage+'-protection.json',meta)
print(stage,'post-window checks',meta)
print('NEEDS_REVIEW' if allfail else 'All controlled windows passed')
