if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inventory4 import *
from statistics import median
from datetime import datetime,timezone
def compare(a):
 idx={key(x):x for x in a}
 def cfg(k):return [v.strip()for v in (row(idx[k])[1]/'last-guard.uci').read_text().splitlines()if v.strip()]
 def script(k,full=False):
  p=P('records')/k.split('/')[0]/'program'
  return {str(f.relative_to(p)):digest(f)for f in sorted(p.rglob('*'))if f.is_file()and(full or f.name!='runner.py')}
 p1=P('records/priority/program/runner.py').read_text()
 p2=P('records/low-controls/program/runner.py').read_text()
 assert p1.replace('range(8,-1,-1)','range(10,-1,-1)')==p2
 configs=[]
 for g,i in [('priority',3),('low-controls',0)]:
  for j,label in enumerate(['','passwall_watch','passwall_log_watch']):
   k=g+'/'+str(i+j).zfill(3)
   if k not in idx or idx[k]['outcome']!='executed':continue
   src='priority/003'
   l,r=cfg(src),cfg(k)
   assert len(l)==len(r)==63
   diffs=[[s,t]for s,t in zip(l,r)if s!=t]
   assert len(diffs)==int(bool(label)) and all(c=="option "+label+" '1'" and d=="option "+label+" '0'"for c,d in diffs)
   assert script(k)==script(src)
   configs.append(dict(case=k,reference=src,nonempty_lines=len(l),changes=diffs,program_files=len(script(k)),guest_and_ui_identical=True,runner_same=script(src,True)==script(k,True),runner_difference='宿主并发槽位上限 9 改为 11'if g!='priority'else''))
 records=[]
 for match,prev in [('low-browse/000','priority/000'),('low-browse/001','priority/006'),('low-browse/002','priority/012'),('low-paired/000','priority/001'),('low-paired/001','priority/002'),('low-paired/002','priority/007'),('low-extra/000','home/000'),('low-extra/001','functions/004'),('low-extra/002','functions/012')]:
  if match not in idx or idx[match]['outcome']!='executed':continue
  r=dict(case=match,original=prev,task_same=task(idx[match])==task(idx[prev]),guest_and_ui_same=script(match)==script(prev),runner_same=script(match,True)==script(prev,True),configuration_same=cfg(match)==cfg(prev))
  records.append(r)
 dump(out/'switches.json',{'control':configs,'repeats':records})
 print('control',len(configs),'variants',[v for v in records if not all(v.values())])
def fps(a):
 rows=[];losses=[];suspensions=[]
 for x in sorted(a,key=key):
  if x['outcome']!='executed' or (x['scene']not in ('house','houseweb','ui-flicker')or 'transitions'in x['args'] or 'edge'in x['args']):continue
  k=key(x)
  st=evidence(x,'milestones')
  start=next((z['t']for z in st if z['step']=='natural:start'),0)
  end=next((z['t']for z in st if z['step']=='natural:end'),0)
  if not (start and end):continue
  def subset(n):return [q for q in evidence(x,n)if start<=q['t']<=end]
  kernel=subset('kernel')
  path=subset('path-audit')
  files=[r for r in subset('file-events')if r['name']=='status.json']
  stamps=[]
  for z in files:
   w=z['value'].get('lease_write')or{}
   if w.get('checked_at')and w.get('checked_uptime'):stamps.append(w['checked_at']-w['checked_uptime'])
  base=round(median(stamps)) if stamps else None
  def counter(r):
   sums=Counter()
   for entry in r.get('drops',[]):
    val=re.search(r'packets (\d+).*proxy-guard:([-\w]+)',entry)
    if val:sums[('in'if entry.startswith('iif')else'out')+'.'+val[2]]+=int(val[1])
   return sums
  def missing(z):return sorted(n for n,v in z['ifaces'].items()if 'br-lan'not in v)
  def space(L):return max([round(v['t']-u['t'],3)for u,v in zip(L,L[1:])]or[0])
  def utc(t):return datetime.fromtimestamp(t+base,tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if base else ''
  for u,v in zip(kernel,kernel[1:]):
   if v['t']-u['t']>=2:suspensions.append([k,utc(u['t']),utc(v['t']),round(v['t']-u['t'],3),round(u['t'],3),round(v['t'],3),max(stamps)-min(stamps)if stamps else ''])
  if not kernel:continue
  reject=counter(kernel[-1])-counter(kernel[0])
  wait=sum('防火墙'in str(f['value'].get('reason'))for f in files)
  revoked=sum((f['value'].get('lease_write')or{}).get('result')=='revoked'for f in files)
  rows.append([k,space(kernel),space(path),space(files),wait,revoked,sum('service_ifaces'in missing(z)for z in kernel),sum('healthy_ifaces'in missing(z)for z in kernel),reject['in.services'],reject['out.services'],reject['in.permit'],reject['out.permit'],len(stamps)])
  arrived={v['tag']for v in evidence(x,'arrivals')}
  for g in subset('sent'):
   if g['start']<start:continue
   lost=[e for e in g['probes'] if e['tag']not in arrived]
   if not lost:continue
   begin=g['start'];endg=g['t']
   near=[z for z in kernel if begin-.75<=z['t']<=endg+.75]
   exact=[z for z in kernel if begin<=z['t']<=endg]
   fw=[z['value'].get('reason')for z in files if begin-1<=z['t']<=endg+1]
   o=[z for z in path if begin-1<=z['t']<=endg+1 and not z['match']]
   losses.append([k,g['n'],round(begin-start,3),round(endg-start,3),len(lost),len(exact),sum(bool(missing(z))for z in exact),len(near),','.join(sorted({e for r in near for e in missing(r)})),len(o),' · '.join(dict.fromkeys(str(s)for s in fw))])
 sheet('kernel-check.csv','编号 内核采样最大间隔秒 路径采样最大间隔秒 状态文件最大间隔秒 防火墙等待记录 撤销记录 服务集合缺少LAN采样 健康集合缺少LAN采样 服务入方向增量 服务出方向增量 许可入方向增量 许可出方向增量 时钟换算样本'.split(),rows)
 sheet('loss-join.csv','编号 组号 发送起点秒 发送结束秒 未到达数 同期内核采样 其中有集合缺少LAN 邻近内核采样 邻近缺少LAN的集合 邻近标识不符采样 邻近理由'.split(),losses)
 sheet('gaps.csv','编号 估计UTC开始 估计UTC结束 间隔秒 路由起点 路由终点 时间偏移极差秒'.split(),suspensions)
 print('observed',len(rows),len(losses),'no rx groups',Counter(v[0]for v in losses if v[4]==4))
if __name__=='__main__':
 a=collect()
 compare(a);fps(a)

