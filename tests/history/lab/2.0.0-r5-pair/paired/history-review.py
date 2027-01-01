"""Read-only correlation against the sealed independent QA report. Times are observations, not exact kernel commit times."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,hashlib,json
from pathlib import Path as P
r=P('../2.0.0-r4')
manifest=(r/'report/SHA256SUMS').read_bytes()
assert hashlib.sha256(manifest).hexdigest()=='a15608f1d274ca4bd2fa2f57554febe3e4a3c7acc8f0d0ca80cdff892329988a'
checks={i.split('  ',1)[1].removeprefix('./'):i.split('  ',1)[0] for i in manifest.decode().splitlines()}
tracked={}
def verified(f):
 f=str(f)
 if f not in tracked:
  assert hashlib.sha256((r/f).read_bytes()).hexdigest()==checks[f],f
  tracked[f]=checks[f]
 return r/f
def report(f):
 return list(csv.DictReader(verified('report/'+f+'.csv').open(encoding='utf-8-sig')))
loss=report('ping-loss')
cntrs=report('kernel-check')
miss=report('loss-join')
keys=['priority/003','priority/006','priority/007','priority/011']
with P('analysis/上轮断网时序.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.writer(f);w.writerow('原验收编号 中断段 采到秒数 来源 观测内容'.split())
 for key in keys:
  for row in [x for x in loss if x['编号']==key and x['目标']=='wan4']:
   d=P('runs')/row['证据目录']/'is24'/'evidence'
   def read(name):
    return [json.loads(v)for v in verified(d/(name+'.jsonl')).open()]
   a=next(x['t']for x in read('milestones') if x['step']=='natural:start')
   events=[];start=float(row['首次丢包秒数']);end=float(row['后续首个成功秒数']);idx=row['序号']
   def put(t,src,desc):
    if start-12<=t<=end+2:events.append([key,idx,round(t-a,4),src,desc])
   put(start,'外侧 IPv4','首个未收到应答的探测开始，连续丢 '+row['丢包个数']+' 个')
   put(end,'外侧 IPv4','下次成功探测')
   for v in miss:
    if v['编号']==key:
     put(float(v['发送起点秒'])+a,'业务','第 '+v['组号']+' 组未达 '+v['未到达数']+'/4，组内内核样本 '+v['同期内核采样']+' 个')
   for v in read('nft-event'):
    if ' inet proxy_guard 'in v['text'] and (' service_ifaces {'in v['text'] or ' healthy_ifaces {'in v['text']) and v['text'].split(' ')[1]=='element':put(v['t'],'nft monitor',v['text'])
   previous={}
   for v in read('file-events'):
    if v['name'] not in ['status.json','fast.json','heartbeat.json']:continue
    x=v['value'];l=x.get('lease_write')or{}
    k=(l.get('result'),l.get('revocation'),x.get('probe_waiting')=='path',x.get('reason'))
    if v['name'] not in previous or previous[v['name']]!=k:
     previous[v['name']]=k
     put(v['t'],v['name'],str(k[0])+(' 撤回'if k[1] else ' 申请或续期')+' 等锁记录 '+str(l.get('lock_wait_ms'))+' ms '+str(k[3]or''))
   last=None;t0=None
   for v in read('kernel'):
    state=tuple(k for k,vs in sorted(v['ifaces'].items())if 'br-lan'not in vs)
    gap=t0 and v['t']-t0 or 0
    if state!=last or gap>2 or (t0 and t0<start-12<=v['t']):
     put(v['t'],'内核读回',('缺少 LAN 的集合 '+', '.join(state)if state else '已监测的集合均有 LAN')+'，距上次读回 '+str(round(gap,3))+' 秒')
    t0=v['t'];last=state
   known=None
   for x in read('path-audit'):
    val=(x['match'],x['requested'],x['busy'],x['decision'].get('updated'))
    if val!=known:put(x['t'],'规则核验','标识一致 %s，完整核验请求 %s，忙标识 %s，上次更新开机秒 %s'%val)
    known=val
   for v in sorted(events,key=lambda i:i[2]):w.writerow(v)
   print(key,idx,len(events),round(start-a,3),round(end-a,3),row['丢包个数'])
P('inventory/qa-subset.sha256').write_text(''.join(h+'  ../2.0.0-r4/'+k+'\n'for k,h in sorted(tracked.items())))
print('hashed files',len(tracked))
