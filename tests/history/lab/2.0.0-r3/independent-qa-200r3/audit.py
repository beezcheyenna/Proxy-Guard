if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from assess import *
from collections import Counter
import csv,statistics as st,datetime
def metrics(xs):
 if not xs:return {}
 m=sorted(xs);return dict(count=len(xs),median=round(st.median(m),2),p95=round(m[int((len(m)-1)*.95)],2),max=round(m[-1],2))
def row(x):
 p=P('runs')/x['run']
 return p,p/x['fw']/'evidence',p/'browser'/'evidence'
def trace(p):
 raw=lines(p/'sent.jsonl');hold=lines(p/'keep.jsonl')
 if not raw:return {}
 receipt=collections.defaultdict(list)
 for a in lines(p/'arrivals.jsonl'):receipt[a['tag']].append(a)
 late=[];ma=[];lat=[];missing=[];paths=Counter();duplicate=0
 for g in raw:
  for r in g['probes']:
   a=receipt[r['tag']];delta=1000*(r['t1']-r['t0'])
   bad=[g['n'],r['tag'],round(r['t0'],3),round(delta,1)]
   if not a:missing.append(bad)
   elif not r.get('echo'):ma.append(bad)
   else:lat.append(delta)
   duplicate+=max(0,len(a)-1)
   if a:
    if a[0]['t']>r['t1']+.005:late.append(bad)
    k=a[0]['source'] in ('10.77.0.2','10.88.0.1','fd77:88::2')
    paths[r['version']+r['proto']+('.direct' if k else '.proxy')]+=1
 ok=[r for r in hold if r.get('ok')]
 tags=[e['tag']for e in ok]
 return dict(groups=len(raw),began=raw[0]['start'],ended=raw[-1]['t'],paths=dict(paths),
             without_receipt=len(missing),arrived_without_echo=len(ma),late=len(late),duplicate=duplicate,first_bad=(missing+ma)[:9],rtt_ms=metrics(lat),
             warm=len(hold),warm_bad=len(hold)-len(ok),warm_missing=sum(not receipt[t] for t in tags),
             warm_ms=metrics([(r['t']-r['t0'])*1000 for r in ok]),warm_gaps_ms=metrics([(b['t']-a['t'])*1000 for a,b in zip(hold,hold[1:])]))
def api(e,b):
 markers=lines(b/'ui.jsonl');sync=next((r for r in lines(e/'milestones.jsonl')if r['step']=='api:wire'),None)
 if not sync:return {}
 start=sync['wall']-sync['t'];raw=lines(e/'sent.jsonl')
 result={}
 for mark in markers:
  if mark['id'].endswith('.state')and isinstance(mark['value'],dict)and mark['value'].get('enforcement'):
   point=datetime.datetime.fromisoformat(mark['t']).timestamp()-start
   probes=[r for g in raw for r in g['probes']if point-4.7<=r['t0']and r['t1']<=point-.4]
   result[mark['id']]=[mark['value']['enforcement'],len(probes),sum(a.get('echo',False)for a in probes)]
 return result
def panel(e,b):
 samples=lines(b/'ui.jsonl')
 active=[z for z in samples if z['id'].startswith('panel.')]
 states=collections.Counter(z['value'][0]for z in active)
 during=[z for z in active if z['value'][0]in ['外网已阻断','Internet access blocked']]
 invisible=[z['id']for z in during if z['value'][1][1][1]in ('No completed checks yet','尚无已完成的检测')]
 rpc=[z for z in samples if z['id']=='rpc-state']
 fields=[z for z in rpc if z['value'].get('last')and z['value'].get('success')==False and z['value'].get('phase')=='waiting'and not z['value'].get('checked')]
 replies=lines(e/'https.jsonl')
 return dict(states=dict(states),blank_during_block=invisible,observations=len(rpc),rpc_failure_in_wait=len(fields),http_503=sum(r['status']==503 and r['flag']=='fail' for r in replies))
def natural(e):
 stamps=lines(e/'milestones.jsonl')
 def at(key):
  return next((z['t']for z in stamps if z['step']==key),None)
 a=at('natural:start');b=at('natural:end')
 if not a or not b:return {}
 def terms(k):return [u for u in lines(e/(k+'.jsonl')) if a<=u['t']<=b]
 kernel=terms('kernel');public=terms('https')
 statuses=terms('status')
 return dict(seconds=round(b-a,2),http=dict(Counter(f"{i['host']} {i['status']}" for i in public if not i['host'].endswith(('browse.test','zone.example.net','qa-lab.googlevideo.com')))),events=len(terms('events')),client_updates=sum(z.get('table','').startswith('passwall') and z.get('op')in(12,14)for z in terms('events')),status=dict(Counter(z['value'].get('enforcement')for z in statuses)),kernel=len(kernel),kernel_affected=sum(bool(z['drops'])for z in kernel),probe_gap=metrics([z['delta']for z in kernel]),clock_gaps=metrics([z['gap']for z in terms('timing')]),visits=dict(Counter(str(z.get('code',z.get('err')))for z in terms('visits'))))
def analyse(x):
 p,e,b=row(x);peer=p/'peer'/'evidence'
 rec=dict(group=x['group'],index=x['index'],run=x['run'],scene=x['scene'],args=x['args'],profile=x['profile'])
 if (e/'sent.jsonl').exists():rec['trace']=trace(e)
 if (peer/'sent.jsonl').exists():rec['external']=trace(peer)
 if x['scene']in ('house','houseweb','watch','ui-flicker'):rec['natural']=natural(e)
 if x['scene']in ('ui-board','ui-flicker'):rec['ui']=panel(e,b)
 if x['scene']=='ui-api':rec['wire_api']=api(e,b)
 return rec
if __name__=='__main__':
 for x in collect():
  if x['outcome']!='in-progress' and (x['scene']in sys.argv[1:]or x['run']in sys.argv[1:]):
   print(json.dumps(analyse(x),ensure_ascii=False))

