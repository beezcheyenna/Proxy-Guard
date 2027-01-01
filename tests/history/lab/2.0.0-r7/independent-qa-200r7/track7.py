if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def extra():
 populations={'switches':[],'performance':[],'browser':[],'udp':[],'swaps':[]}
 for i in files:
  r,c,d,b=load(i)
  if c['result'] in ('in-progress',)or c['scenario'] not in ('ui-r7ip','ui-r7logs','ui-r7udp','ui-swap4'):continue
  use=list(lines(b/'ui.jsonl'));pool={x['id']:x for x in use}
  for x in lines(d/'switch7.jsonl'):
   y=x['value'];populations['switches'].append([i,c['fw'],x['label'],x['uci']==' '.join(x['requested']),y['state'],y.get('covered'),y.get('observed'),x.get('previous'),y.get('checked_uptime'),round(x['elapsed'],3)])
  if c['scenario']=='ui-r7udp':
   diag=pool.get('diag.udp',{}).get('value') or ['?']*3
   populations['udp'].append([i,c['fw'],' '.join(c['args']),*diag,pool.get('diag.download-match',{}).get('value'),pool.get('udp.wording',{}).get('value'),simple(pool.get('udp.wording',{}).get('detail'))[:135]])
  if c['scenario']=='ui-swap4':
   phase=None;mode=None
   for u in use:
    if u['id']!='swap4.sample':continue
    x=u['value'];a=u.get('detail')or {}
    if not x.get('head')or not x.get('latest'):continue
    if (phase,mode)!=(x.get('phase'),x.get('mode')):
     phase,mode=x.get('phase'),x.get('mode')
     populations['swaps'].append([i,c['fw'],u['t'],x['seq'],phase,mode,a.get('mode'),x['head'],x['latest'],x.get('web')])
  if c['scenario']!='ui-r7logs':continue
  sizes={j['sample']:(j['n'],sum(j['bytes']))for j in lines(d/'seed.jsonl')}
  for w in lines(d/'performance.jsonl'):
   name=w['label'];rss=w['rss']
   populations['performance'].append([i,c['fw'],name,w['attempt'],*sizes.get(name,['','']),w['ms'],w['bytes'],w['cpu_pct'],max((rss.get(k,0)for k in ('lua','lua5.1','proxy_guard')),default=0) or None,rss.get('rpcd'),rss.get('uhttpd'),len(w['samples']),simple(rss)])
  label=c['args'][0];ex=data(d/('expected-'+label+'.json'))
  windows=[j.get('keys')for j in pool.get('ui.log-projection',{}).get('value',[]) if j.get('keys')]
  samples=[z for z in lines(b/'replies7.jsonl') if z['method']=='logs']
  if ex:
   populations['browser'].append([i,c['fw'],label,len(ex['events']),len(ex['details']),[len(w)for w in windows],ex['events']in windows,ex['details']in windows,ex['skipped'],len(samples),sum(s.get('rc')==0 for s in samples),[round(s.get('age',-1),1)for s in samples]])
 for k,cols in {'switches':'编号 固件 入口 请求与保存一致 状态 已涵盖 观察到 上次观测秒 本次观测秒 调用至读数秒','performance':'编号 固件 组 序号 有效行 输入字节 RPC毫秒 返回长度 来宾CPU含采样百分比 脚本进程最大RSS采样KiB rpcd最大RSS采样KiB uhttpd最大RSS采样KiB 采样数 各进程峰值KiB','browser':'编号 固件 规模 预期事件 预期详情 页面条数 事件逐条且顺序一致 详情逐条且顺序一致 跳过损坏行 RPC请求 成功返回 浏览器请求毫秒','udp':'编号 固件 场景 启用 跳过 状态 诊断下载匹配 文字匹配 文字','swaps':'编号 固件 UTC 帧 操作 画面模式 响应模式 联网状态 最近检查 HTTPS'}.items():
  sheet(k+'.csv',cols,populations[k])
 return populations
if __name__=='__main__':
 p=extra()
 for code in sys.argv[1:]:
  for k,v in p.items():
   for row in v:
    if row[0]==code or k==code:print(k,*row)

