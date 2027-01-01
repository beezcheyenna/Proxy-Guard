"""Per-probe timeline for the fw4 and provider-timeout controls."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,collections as C,sys
from review import rows,read
A=json.loads(read(P('net/analysis.json')))
out={}
def sheet(path,heads):
 f=P(path).open('w',encoding='utf-8-sig',newline='')
 w=csv.writer(f);w.writerow(heads);return f,w
sf,sw=sheet('net/逐路收发.csv',['轮次','组号','路径','发送起点秒','TCP 或 UDP 已连接秒','收发结束秒','到站秒','到站源地址','回显','错误','重传','标记'])
kf,kw=sheet('net/持续TCP.csv',['轮次','第几项','发送起点秒','本次结束秒','到站秒','到站源地址','回显','错误','标记'])
for key in ['net-D','net-D2','net-E','net-H','net-C','net-C2']:
 if key not in A or A[key]['status']!='executed':continue
 a=A[key];d=P(a['path'])/a['platform']/'evidence'
 arrivals=rows(d,'arrivals');arr={r['tag']:r for r in arrivals}
 sent=rows(d,'sent');keep=rows(d,'keep');tr=rows(d,'transitions')
 times={x['step']:x['t'] for x in rows(d,'milestones')}
 is_c=key in ('net-C','net-C2')
 z0=times['sustained-both']if is_c else times['fw4-reload']
 rel=lambda x:None if x is None else round(x-z0,5)
 q=out[key]={'clock_origin':'sustained-both'if is_c else 'fw4-reload','origin_uptime':z0}
 q['source_by_channel']={}
 for group in ('plain','pre','run','keep'):
  sq=q['source_by_channel'][group]={}
  for r in arrivals:
   if not r['tag'].startswith('QA2-'+group):continue
   name='4tcp'if group=='keep'else r['tag'].rsplit('-',1)[1]
   sq.setdefault(name,{})
   sq[name][r['source']]=sq[name].get(r['source'],0)+1
 mismatch=[]
 outcomes=[]
 for g in sent:
  echoes=0;arrived=0
  for x in g['probes']:
   r=arr.get(x['tag'],{});ch=x['version']+x['proto'];echoes+=int(x['echo']);arrived+=int(bool(r))
   sw.writerow([key,g['n'],ch,rel(x['t0']),rel(x.get('connected')),rel(x['t1']),rel(r.get('t')),r.get('source'),x['echo'],x.get('error'),x.get('retrans'),x['tag']])
   if bool(r)!=x['echo']:mismatch.append(dict(g=g['n'],probe=x,arrived=r))
  outcomes.append({'g':g['n'],'start':rel(g['start']),'end':rel(g['t']),'n':echoes,'arrivals':arrived})
 q['unmatched']=mismatch
 q['groups']=len(sent)
 q['boundary']=[e for e in outcomes if e['arrivals']!=e['n'] or 0<e['n']<4]
 q['fully_silent']=[e['g'] for e in outcomes if e['arrivals']==e['n']==0]
 q['fully_echoed']=[e['g'] for e in outcomes if e['arrivals']==e['n']==4]
 individual=[x for g in sent for x in g['probes']if x['echo'] and x['t1']>z0]
 q['after_return_first_echo']={ch:next((dict(tag=x['tag'],start=rel(x['t0']),arrival=rel(arr[x['tag']]['t']),echo=rel(x['t1'])) for x in individual if x['version']+x['proto']==ch),None)for ch in ('4tcp','4udp','6tcp','6udp')}
 q['first_full_after_zero']=next((e for e in outcomes if e['start']>0 and e['n']==4),None)
 last_bad=max([e['g'] for e in outcomes if e['n']<4]or [0])
 q['first_full_after_last_loss']=next((e for e in outcomes if e['start']>0 and e['g']>last_bad and e['n']==4),None)
 bad=[];good=[]
 for i,x in enumerate(keep):
  r=arr.get(x.get('tag',''),{})
  kw.writerow([key,i+1,rel(x.get('t0')),rel(x['t']),rel(r.get('t')),r.get('source'),x.get('ok',False),x.get('error'),x.get('tag')or('n='+str(x['n']))])
  info=dict(index=i+1,t=rel(x['t']),start=rel(x.get('t0')),tag=x.get('tag'),sequence=x.get('n'),error=x.get('error'))
  (good if x.get('ok')else bad).append(info)
 q['persistent']=dict(errors=bad,ok=len(good),before_failure=next((z for z in reversed(good)if bad and z['index']<bad[0]['index']),None),after_failure=next((z for z in good if bad and z['index']>bad[-1]['index']),None),first_success_after_zero=next((z for z in good if z['t']>0),None),no_receipt=[x['tag'] for x in keep if x.get('ok')and x['tag']not in arr])
 if is_c:
  block=[z for z in tr if z['verdict']=='blocked' and z['t']>=z0]
  if block:
   x,y=block[0]['t'],block[-1]['t']
   start=next(z for z in reversed(tr)if z['t']<x)
   end=next(z for z in tr if z['t']>y)
   q['last_before_block']=start
   q['first_blocked']=block[0]
   q['last_blocked']=block[-1]
   q['first_after_block']=end
   q['all_blocked']=all(z['verdict']=='blocked' for z in tr if x<=z['t']<=y)
   q['inside_fully']=[g['n'] for g in sent if g['start']>=x and g['t']<=y]
   q['arrivals_between_blocked_snapshots']=[z for z in arrivals if x<=z['t']<=y]
   q['first_boundary_kernel']=[z for z in rows(d,'kernel')if x-1.8<z['t']<x+1]
   print(key,'first blocked',x,'last blocked',y,'within',len(q['inside_fully']),'arrivals',len(q['arrivals_between_blocked_snapshots']),'mismatch',len(mismatch))
 else:print(key, q['first_full_after_last_loss'],q['persistent']['after_failure'],len(bad),q['source_by_channel']['run'])
sf.close();kf.close()
P('net/paths.json').write_text(json.dumps(out,ensure_ascii=False,indent=1)+'\n')
