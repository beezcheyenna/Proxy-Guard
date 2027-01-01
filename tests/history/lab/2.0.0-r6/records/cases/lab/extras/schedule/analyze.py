"""Reconcile guest-only UTC+8 scheduling with independent receipt, echo and status samples."""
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

from pathlib import Path
import collections, csv, json, statistics, datetime as dt
from collections import Counter
BASE=Path(__file__).resolve().parent
ROOT=BASE.parent.parent
assert str(BASE)==(_lab_root + '/projects/2.0.0-r6/extras/schedule')
def rows(d,key):
 p=d/(key+'.jsonl')
 if not p.is_file():return []
 return [json.loads(x)for x in p.read_text().splitlines()if x.endswith('}')]
def local(epoch):
 return dt.datetime.fromtimestamp(epoch,dt.timezone(dt.timedelta(hours=8))).isoformat(timespec='milliseconds')
def maximum_gap(times):
 return round(max((b-a for a,b in zip(times,times[1:])),default=0),4)
def analyze(folder,meta):
 evidence=folder/meta['fw']/'evidence'
 get=lambda k:rows(evidence,k)
 markers=get('milestones')
 bykey={z['step']:z for z in markers}
 checks=[z['key']for z in get('checks') if z['result']!='ok']
 name=folder.name
 outcome={'run':name,'firmware':meta['fw'],'core':meta['client'],'result':meta['result'],'review':checks}
 if 'natural:end' not in bykey:
  outcome.update(partial=True,last=markers[-1]['step']if markers else '',error=str(meta.get('error',''))[:100])
  return outcome
 timer=bykey['scheduled:plan']
 a=timer['begin'];b=timer['end']
 assert local(a)[11:19]=='05:59:58' and b-a==52 and local(b)[11:19]=='06:00:50'
 traces=get('schedule-send')
 pings=get('ping')
 t0=bykey['natural:start']['t'];t1=bykey['natural:end']['t']
 clocks=[r['wall']-r['start'] for r in traces+pings if t0<=r['start']<t1]
 if not clocks:return dict(outcome,partial=True,last='missing clock markers')
 offset=statistics.median(clocks)
 drift=max(clocks)-min(clocks)
 start=a-offset;finish=b-offset
 assert abs(finish-start-52)<.0001
 route=bykey['calibrated']['paths']
 expected=dict(zip(('4tcp','4udp','6tcp','6udp'),route))
 arrivals=get('arrivals');destinations=collections.defaultdict(list)
 for r in arrivals:destinations[r['tag']].append(r)
 def path(r):
  src=r['source']
  if src in ('10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60'):return 'direct'
  if src in ('9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1'):return 'proxy'
  return 'unknown'
 regular=get('sent');pages=get('visits')
 echoes={r['tag']:r for r in get('schedule-echo')}
 fields=[]
 def mark(t,label,target,result,tag='',end=None,arrive=None,src=''):
  if not (t0<=t<=t1):return
  fields.append([local(t+offset),round(t-start,6),round(t-finish,6),label,target,result,tag,''if end is None else round(end-start,6),''if arrive is None else round(arrive-start,6),src])
 for r in pings:mark(r['start'],'ICMP',r['target'],'OK' if r.get('ok')else 'timeout',r['n'],r['t'])
 for r in get('file-events'):
  if r['name']=='status.json':
   state=r['value'];mark(r['t'],'status',state.get('phase'),state.get('reason',''))
 for r in get('status'):
  s=r['value'];mark(r['t'],'rpc',s.get('enforcement'),s.get('reason',''))
 for r in get('kernel'):
  mark(r['t'],'nft','no LAN in set',','.join(k for k,v in r.get('ifaces',{}).items()if not v))
 for r in get('events'):
  if r['table']=='passwall'and r['op'] in (12,14):mark(r['t'],'passwall',r['name'],r['op'])
 for r in get('snapshots'):
  s=r['state'];mark(r['t'],'snapshot',r['key'],s.get('enforcement',''))
 for r in get('https'):mark(r['t'],'HTTPS receipt',r.get('host'),r.get('status'))
 for r in pages:mark(r['start'],'page',r['host'],r.get('code',r.get('err')),end=r['t'])
 for r in get('keep'):
  hit=destinations.get(r.get('tag'),[{}])[0]
  mark(r.get('t0',r['t']),'keep','4tcp',r.get('ok',r.get('error','')),r.get('tag',''),r['t'],hit.get('t'),hit.get('source',''))
 for g in regular:
  for r in g['probes']:
   hit=destinations.get(r['tag'],[{}])[0]
   mark(r['t0'],'new',r['version']+r['proto'],r['echo'],r['tag'],r['t1'],hit.get('t'),hit.get('source',''))
 for r in traces:
  hit=destinations.get(r['tag'],[{}])[0]
  mark(r['start'],'UDP timer',r['version']+'udp',r['tag']in echoes,r['tag'],echoes.get(r['tag'],{}).get('t'),hit.get('t'),hit.get('source',''))
 for r in arrivals:
  mark(r['t'],'receiver',r['protocol'],path(r),r['tag'],src=r['source'])
 phase=lambda t:'pre' if t<start else 'window' if t<finish else 'post'
 def summarize(section,x,y):
  contains=lambda t:x<=t<y
  clean=lambda z:contains(z['start'])and contains(z['t'])
  received=lambda z:bool(destinations.get(z['tag']))
  sample=[z for z in regular if clean(z)]
  flow=[r for g in sample for r in g['probes']]
  edges=[z for z in traces if clean(z)]
  visits=[z for z in pages if clean(z)]
  keep=[z for z in get('keep') if contains(z.get('t0',z['t']))and contains(z['t'])]
  stat=[z['value'] for z in get('status') if contains(z['t'])]
  pingresult={}
  for key in ['gateway4','gateway6','wan4','wan6']:
   sub=[z for z in pings if z['target']==key and clean(z)]
   pingresult[key]=[sum(not z.get('ok') for z in sub),len(sub)]
  mismatch=[z for z in flow if any(path(h)!=expected[z['version']+z['proto']] for h in destinations.get(z['tag'],[]))]
  loss=[z for z in sample if all(not received(p)for p in z['probes'])]
  wan=[r for r in arrivals if contains(r['t'])]
  return dict(seconds=round(y-x,3),groups=len(sample),all_missing=len(loss),probes=len(flow),
              tag_hits=sum(received(r) for r in flow),echo=sum(r['echo']for r in flow),path_diff=len(mismatch),
              by_path=Counter(path(h)for r in flow for h in destinations.get(r['tag'],[])),
              ping_loss_sample=pingresult,edge=[sum(received(r)for r in edges),sum(r['tag']in echoes for r in edges),len(edges)],
              edge_path_diff=sum(any(path(h)!=expected[r['version']+'udp']for h in destinations.get(r['tag'],[])) for r in edges),
              visit_status=Counter(str(z.get('code',z.get('err'))) for z in visits),
              keep=[sum(bool(z.get('ok'))for z in keep),len(keep)],
              https=Counter(z['host']+' '+str(z['status']) for z in get('https')if contains(z['t'])),
              new_set=Counter(z['name']for z in get('events')if z['table']=='passwall'and z['op'] in (12,14) and contains(z['t'])),
              state=Counter(v.get('enforcement')for v in stat),exit=Counter(str((v.get('exit_check')or{}).get('outcome'))for v in stat),
              receiver_all=Counter(r['protocol']+'_'+path(r)for r in wan),
              marked_gaps=dict(regular=maximum_gap([r['start']for r in sample]),ping=maximum_gap([r['start']for r in pings if r['target']=='wan4' and clean(r)]),audit=maximum_gap([r['t']for r in get('kernel')if contains(r['t'])])))
 phases={k:summarize(k,x,y)for k,x,y in [('pre',t0,start),('window',start,finish),('post',finish,t1),('steady',finish+60,t1)]}
 # Reconcile edge sends and all arrivals separately. Do not discard packets that
 # straddle either boundary or equate a delayed reply with a bypass.
 pointsets={}
 for k in ('4','6'):
  data=[r for r in traces if r['version']==k]
  before=[r for r in data if r['wall']<a]
  during=[r for r in data if a<=r['wall']<b]
  after=[r for r in data if r['wall']>=b]
  arrived=lambda j:bool(destinations.get(j['tag']))
  interval=lambda x,y:[z for z in data if x<=z['wall']<y]
  ms=lambda r,e:None if r is None else round((r['wall']-e)*1000,2)
  mark1=lambda s:next((r for r in s if arrived(r)),None)
  seen=[r for r in during if arrived(r)]
  pointsets[k]=dict(before_last_seen_ms=ms(mark1(reversed(before)),a),
    first_missing_ms=ms(next((r for r in during if not arrived(r)),None),a),
    last_missing_ms=ms(next((r for r in reversed(during)if not arrived(r)),None),b),
    first_post_seen_ms=ms(mark1(after),b),missing_after_first_post=sum(not arrived(r) for r in after if mark1(after) and r['wall']>=mark1(after)['wall']),
    max_gap_start_s=maximum_gap([r['wall']for r in interval(a-3,a+3)]),
    max_gap_end_s=maximum_gap([r['wall']for r in interval(b-3,b+3)]),
    datagrams_from_window_received=[r['tag']for r in seen],
    missing_before=sum(not arrived(r)for r in before),send_errors=sum('error'in r for r in data))
 def state(z):
  s=z['state'];p=s.get('schedule')or{};e=s.get('exit_check')or{}
  return dict(local=local(z['t']+offset),active=p.get('active'),policy=s.get('enforcement'),reasons=s.get('block_reasons'),exit=e.get('outcome'),ip=e.get('observed'))
 recovery={}
 for label in ['4tcp','4udp','6tcp','6udp','wan4','wan6','gateway4','gateway6','page','keep']:
  first=[]
  if label=='keep':
   first=[(r.get('t0',r['t']),r['t'],bool(r.get('ok')))for r in get('keep')]
  elif label=='page':
   first=[(r['start'],r['t'],r.get('code')==204)for r in pages]
  elif label in expected:
   first=[(p['t0'],p['t1'],bool(p['echo'])and p['tag']in destinations)for g in regular for p in g['probes']if p['version']+p['proto']==label]
  else:
   first=[(r['start'],r['t'],r['ok'])for r in pings if r['target']==label]
  after=[(x,y,ok)for x,y,ok in first if finish<=x and y<=t1]
  last_pre=next((r for r in reversed(first)if t0<=r[0] and r[1]<start and r[2]),None)
  first_post=next((r for r in after if r[2]),None)
  recovery[label]=dict(last_pre_s=round(last_pre[1]-start,4)if last_pre else None,
                       first_post_start_s=round(first_post[0]-finish,4)if first_post else None,
                       first_post_reply_s=round(first_post[1]-finish,4)if first_post else None,
                       loss_before_return=sum(not ok for x,y,ok in after if not first_post or x<first_post[0]),
                       loss_after_return=sum(not ok for x,y,ok in after if first_post and x>first_post[0]))
 details={v['key']:state(v)for v in get('snapshots')if v['key'].startswith('timer-')}
 sends_in_window={p['tag']for z in regular for p in z['probes']if start<=p['t0']<finish}
 sends_in_window.update(r['tag']for r in traces if a<=r['wall']<b)
 sends_in_window.update(r['tag']for r in get('keep')if 'tag'in r and start<=r['t0']<finish)
 cross=Counter()
 for r in arrivals:
  if r['tag']in sends_in_window:cross[phase(r['t'])]+=1
 raw_inside=[dict(tag=r['tag'],source=r['source'],at=local(r['t']+offset))for r in arrivals if start<=r['t']<finish]
 checks_incomplete=[]
 def verify(label,cond):
  if not cond:checks_incomplete.append(label)
 verify('clock-precision',drift<.025)
 verify('steady-clock',all(abs(z['wall']-z['t']-offset)<.10 for z in markers if 'wall'in z and z['step']!='scheduled:plan'))
 verify('after-first-reply',all(r['first_post_reply_s'] is not None and r['loss_after_return']==0 for r in recovery.values()))
 verify('gateway',all(z.get('ok') for z in pings if t0<=z['start']<t1 and z['target'].startswith('gateway')))
 verify('edge-no-error',not get('schedule-socket-error') and not any('error'in r for r in traces))
 verify('edge-coverage',all(x['max_gap_start_s']<.30 and x['max_gap_end_s']<.30 and x['last_missing_ms'] is not None and x['first_post_seen_ms'] is not None for x in pointsets.values()))
 verify('receiver-silent-in-window',not raw_inside)
 verify('in-window-sends-not-forwarded-within-window',not cross['window'])
 verify('pages-denied',not any(start<=z['t']<finish and z.get('host','').startswith('m') and z.get('status')==204 for z in get('https')))
 for name in ('pre','window','steady'):
  x=phases[name];blocked=name=='window'
  verify(name+'-coverage',x['groups']>10 and min(z[1]for z in x['ping_loss_sample'].values())>=25 and sum(x['visit_status'].values())>5)
  verify(name+'-edge',x['edge'][0]==x['edge'][1]==(0 if blocked else x['edge'][-1]))
  verify(name+'-traffic',x['tag_hits']==x['echo']==(0 if blocked else x['probes']) and not x['path_diff']and not x['edge_path_diff'])
  verify(name+'-page',x['visit_status'].get('204',0)==(0 if blocked else sum(x['visit_status'].values())))
  verify(name+'-ping',all(v[0]==(v[1] if blocked and k.startswith('wan')else 0)for k,v in x['ping_loss_sample'].items()))
  if not blocked:
   verify(name+'-addresses',sum(x['new_set'].values())>0)
   verify(name+'-keep',x['keep'][0]==x['keep'][1] and x['keep'][1]>20)
  else:verify(name+'-keep',x['keep'][0]==0)
 with (BASE/(folder.name+'-timeline.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  table=csv.writer(f);table.writerow('UTC+8时刻 相对起点秒 相对结束秒 来源 项目 状态 标记或序号 结束相对起点秒 到达相对起点秒 接收端来源'.split())
  table.writerows(sorted(fields,key=lambda v:v[1]))
 outcome.update(begin=local(a),end=local(b),clock_span_s=round(drift,6),duration_s=round(t1-t0,3),baseline=expected,
   recovery=recovery,phases=phases,boundaries=pointsets,snapshots=details,in_window_arrivals=raw_inside,window_sends_by_receive_phase=cross,
   observer_errors=get('observe-err'),socket_errors=get('schedule-socket-error'),review_joins=checks_incomplete)
 return outcome
def main():
 answers=[]
 for f in sorted((ROOT/'runs').glob('*/case.json')):
  meta=json.loads(f.read_text())
  if meta.get('scenario')!='schedule4':continue
  if meta['result']=='in-progress':
   print(f.parent.name,'in progress');continue
  answer=analyze(f.parent,meta);answers.append(answer)
  print(f.parent.name,meta['result'],answer['review'],answer.get('review_joins'),answer.get('error',''))
  if answer.get('partial'):continue
  for key,v in answer['phases'].items():
   print(key,'4way',v['tag_hits'],v['echo'],v['probes'],'route_diff',v['path_diff'],'ping',v['ping_loss_sample']['wan4'],v['ping_loss_sample']['wan6'],'http',v['visit_status'],'keep',v['keep'],'edge',v['edge'])
  print('arrivals during',len(answer['in_window_arrivals']),'send window received in',answer['window_sends_by_receive_phase'])
  for key,v in answer['boundaries'].items():
   print(key,'first seen after window ms',v['first_post_seen_ms'],'missing thereafter',v['missing_after_first_post'])
 (BASE/'schedule-results.json').write_text(json.dumps(answers,indent=2,ensure_ascii=False)+'\n')
if __name__=='__main__':main()
