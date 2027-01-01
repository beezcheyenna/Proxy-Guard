if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from analyze import *
rr=obj(out/'observed.json')
episodes=[];groupnotes=[];phases=[];historical=[]
def stamp(x):return round(x,3)
for r in rr:
 if r['status']!='executed':continue
 v=r['version'];name=r['pair'];key=name+'-'+v
 run=P('runs')/r['folder'];d=run/'is24/evidence';a,b=r['span']
 if v=='r4' and name in ('pw003-1','pw006-1'):
  old={'pw003-1':'is24-pwxr-house-case-45f187','pw006-1':'is24-pwxr-houseweb-case-efd110'}[name]
  case=P((_lab_root + '/projects/2.0.0-r4/runs'))/old
  o=obj(case/'case.json');n=obj(run/'case.json')
  assert all(o[k]==n[k]for k in ('fw','client','args','scenario','profile'))
  assert sha(case/'is24/evidence/last-guard.uci')==r['cfg']
  for k in ['guest/netlab.py','guest/wire.py','guest/activity.py','guest/pingcheck.py',r['package']]:assert o['kit'][k]==n['kit'][k]
  historical.append(dict(current=key,reference=str(case),config_digest=r['cfg'],package=r['package_digest'],scenario=n['scenario'],args=n['args']))
 def collect(which):return lines(d/(which+'.jsonl'))
 kk=[u for u in collect('kernel')if a<=u['start']and u['t']<=b]
 events=[u for u in collect('file-events') if a<=u['t']<=b and u['name']=='status.json']
 pings=[u for u in collect('ping')if a<=u['start']and u['t']<=b]
 sent=[u for u in collect('sent')if a<=u['start']and u['t']<=b]
 recv={u['tag']:u for u in collect('arrivals')}
 visits=[u for u in collect('visits')if a<=u['start']and u['t']<=b]
 probes=[u for u in collect('https') if a<=u['t']<=b and u['host']in ('hb.pghb.app','one.test','two.test')]
 marks=collect('milestones')
 eth=[u for u in collect('events')if a<=u['t']<=b and u['table']=='passwall'and u.get('op')in (12,14)]
 def missing(g):return [p['version']+p['proto']for p in g['probes']if p['tag']not in recv]
 def closest(samples,t):return min(samples,key=lambda u:abs(t-u['t']),default={'t':t})
 def arg(t,kind):
  return min((z for z in pings if z['target']==kind),key=lambda u:abs(u['start']-t))
 def mark(t):
  for i in reversed(marks):
   if i['step']=='window:begin' and i['t']<=t:return i['window']
  return 'all'
 for g in sent:
  t=g['start'];mid=(t+g['t'])/2
  k=closest(kk,mid);state=closest(events,mid).get('value',{})
  groupnotes.append([key,mark(t),g['n'],stamp(t-a),stamp(g['t']-a),'+'.join(missing(g)),sum(u['echo']for u in g['probes']),*(int(arg(t,target)['ok'])for target in ('wan4','wan6','gateway4','gateway6')),stamp(k['t']-a),','.join(n for n,l in k.get('ifaces',{}).items() if 'br-lan' not in l),total(k)['in/services'],state.get('reason'),(state.get('lease_write')or{}).get('result')])
 for target in ('wan4','wan6','gateway4','gateway6'):
  seg=r[target+'_seg']
  for row in seg:
   t=row['start'];l=row['last'];e=row['restored'] or b
   groups=[g for g in sent if g['start']<e and g['t']>=t-.4]
   kernels=[k for k in kk if t-1<=k['t']<=e+.25]
   sts=[s['value'] for s in events if t-1.5<=s['t']<=e+.45]
   episodes.append([key,mark(t),target,stamp(t-a),row['n'],stamp(l-a),stamp(e-a)if row['restored']else '',row.get('to_next_s',''),sum(len(missing(g))for g in groups),sum(len(missing(g))==4 for g in groups),','.join(sorted({name for k in kernels for name,ls in k['ifaces'].items()if 'br-lan'not in ls})),','.join(sorted({s.get('reason','')for s in sts})),','.join(sorted({str((s.get('lease_write')or{}).get('result',''))for s in sts}))])
 windows=[i for i in marks if i['step']=='window:begin']
 for u in windows or [dict(t=a,window='all')]:
  left=u['t'];label=u['window'];right=next((m['t'] for m in marks if m['step']=='window:end'and m['window']==label),b)
  groups=[g for g in sent if left<=g['start']<right]
  state=[s['value'] for s in events if left<=s['t']<right]
  kernel=[k for k in kk if left<=k['t']<right]
  delta=(total(max((k for k in kk if k['t']<right),key=lambda k:k['t'],default=kk[-1]))-total(max((k for k in kk if k['t']<left),key=lambda k:k['t'],default=kk[0])))
  changes=[t for t in eth if left<=t['t']<right]
  pages=[p for p in visits if left<=p['start']<right]
  host=[p for p in probes if left<=p['t']<right]
  def rate(label):
   pts=[z for z in pings if left<=z['start']<right and z['target']==label]
   return '%d/%d'%(sum(not z['ok']for z in pts),len(pts))
  holds=[t for t in r['artificial'] if t['label']==label]
  dur=stamp(holds[-1]['elapsed']) if holds else 0
  wait=stamp(changes[0]['t']-holds[0]['t']) if holds and changes else ''
  phases.append([key,label,stamp(left-a),dur,wait,len(changes),*(rate(k)for k in ('wan4','wan6','gateway4','gateway6')),sum(len(missing(g))for g in groups),4*len(groups),sum(len(missing(g))==4 for g in groups),sum(p.get('code')==204 for p in pages),len(pages),sum(p['status']in (200,204)for p in host),len(host),sum('br-lan' not in s['ifaces'].get('service_ifaces',[])for s in kernel),delta['in/services'],','.join(sorted({str((s.get('lease_write')or{}).get('result',''))for s in state})),','.join(sorted({s.get('reason','')for s in state}))])
dump('baseline-link.json',historical)
sheet('groups.csv','组 片段 发送序号 首发秒 完成秒 未达子流 回声数 最近外4成功 最近外6成功 最近内4成功 最近内6成功 最近内核秒 缺LAN集合 入向服务丢弃 近邻状态 许可',groupnotes)
sheet('loss.csv','组 片段 目标 首次失联秒 连续失败 末次失联秒 下次成功发起秒 首败至下次成功秒 邻近业务缺收 邻近四路全失 邻近缺LAN集合 邻近状态 邻近许可',episodes)
sheet('windows.csv','组 片段 开始秒 共享读取秒 首次地址变化距加锁秒 地址变动 外4丢包 外6丢包 内4丢包 内6丢包 业务未达 业务总数 四路全失组 页面成功 页面总数 探测站正常响应 探测站响应 服务集合缺LAN采样数 入向服务丢弃增量 许可 状态',phases)
for z in phases:
 if z[0].startswith('focus'):print(*z[:19],str(z[19])[:55],str(z[20])[:65])
for z in episodes[:12]:print('ping',*z[:11])

