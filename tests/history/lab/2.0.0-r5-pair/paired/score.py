"""Independent receipt + lease comparison. Guest monotonic seconds and endpoint-received tags."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter,defaultdict
import json, re, statistics, math, sys, csv, hashlib, itertools
from functools import lru_cache
out=P('analysis')
def write(name,obj):
 (out/name).write_text(json.dumps(obj,ensure_ascii=False,indent=1)+'\n')
def export(name,data):
 if not data:return
 with (out/name).open('w',encoding='utf-8-sig')as f:
  c=csv.DictWriter(f,fieldnames=list(data[0]));c.writeheader();c.writerows(data)
def rnd(x):return round(x,4)
def summary(seq):
 z=sorted(seq)
 if not z:return {'n':0}
 return {'n':len(z),'p50':rnd(statistics.median(z)),'p95':rnd(z[math.ceil(len(z)*.95)-1]),'max':rnd(z[-1])}
def gaps(events):
 return summary(j['t']-i['t'] for i,j in itertools.pairwise(events))
def route(source):
 if source in ['10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60']:return 'direct'
 if source in ['9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1']:return 'proxy'
 return 'unknown'
def analyze(label):
 path=P('runs')/label; info=json.load((path/'case.json').open())
 d=path/'is24/evidence'
 assert info['result']=='executed' and info['is24']['exit']==0
 @lru_cache(None)
 def rows(name):
  f=d/(name+'.jsonl')
  return [json.loads(r) for r in f.open() if r.strip()] if f.exists() else []
 milestones=rows('milestones')
 a,b=[next(x['t']for x in milestones if x['step']==k)for k in ('natural:start','natural:end')]
 relative=lambda t:rnd(t-a)
 windows=[(r['window'],r['t'],next(o['t']for o in milestones if o['step']=='window:end' and o['window']==r['window']))for r in milestones if r['step']=='window:begin']
 def window(t):return next((n for n,x,y in windows if x<=t<y),'boundary')
 def inwin(key,lo=a,hi=b):return [x for x in rows(key)if lo<=x['t']<hi]
 def rule(s):
  return {k:int(v)for k,v in re.findall(r'counter packets (\d+) bytes \d+ drop comment "proxy-guard:([^"]+)"',s)}
 start=next(x for x in milestones if x['step']=='natural:start')
 ident=info['profile']
 results={'run':label,'version':ident,'fixed':info['fixed'],'ipk':info['kit'][info['pkg']],'guest_boot':info['is24']['boot_time'],'duration':rnd(b-a),'start_wall':start['wall'],'start_mono':a,'end_mono':b}
 pkgs=(d/'packages-after').read_text().splitlines()
 results['installed']=[x for x in pkgs if x.startswith(('luci-app-proxy-guard ','luci-app-passwall ','xray-core ','firewall4 ','kernel '))]
 assert 'luci-app-proxy-guard - '+ident in pkgs
 cfg=(d/'active.uci').read_text()
 assert cfg==(d/'last-guard.uci').read_text()
 results['uci_sha256']=hashlib.sha256(cfg.encode()).hexdigest()
 results['settings']=dict(re.findall(r"option (\w+) '([^']*)'",cfg))
 for k,v in {'enabled':'1','debug':'1','log_kib':'512','resource_monitor':'1','diagnostics_enabled':'1','passwall_watch':'1','passwall_log_watch':'1','check_mode':'public','schedule_enabled':'1','schedule_start':'05:59:58','schedule_end':'06:00:50','schedule_utc_offset':'+08:00','udp_check':'0','exit_check':'1','expected_exit4':'9.9.9.9'}.items():
  assert results['settings'].get(k)==v,(k,results['settings'].get(k))
 results['checks']={'total':len(rows('checks')),'review':[x for x in rows('checks') if x['result']!='ok']}
 rec=defaultdict(list)
 for t in rows('arrivals'):rec[t['tag']].append(t)
 data=[]; expected={x['key']:x['paths']for x in rows('samples')}
 baseline=next(x['paths'] for x in rows('samples')if x['key'].startswith('pre') and x['paths']==['proxy','proxy','direct','direct'])
 for g in rows('sent'):
  for k,r in enumerate(g['probes']):
   got=rec[r['tag']];mode=route(got[0]['source']) if got else ''
   data.append(dict(run=label,window=window(g['start']),group=g['n'],tag=r['tag'],t=relative(r['t0']),end=relative(r['t1']),arrived=len(got),recv=relative(got[0]['t']) if got else '',echo=int(r['echo']),via=mode,expected=baseline[k],mismatch=int(bool(got)and mode!=baseline[k]),error=r.get('error',''),retrans=r.get('retrans','')))
 export(label+'-tags.csv',data)
 assert len(data)==len({r['tag']for r in data})
 ping=rows('ping');vis=rows('visits');ev=rows('events')
 def get(n,x,y):
  probes=data if n=='all' else [r for r in data if r['window']==n]
  s=[r for r in vis if x<=r['start']<y];kept=inwin('keep',x,y)
  e=[v for v in ev if x<=v['t']<y and v['table']=='passwall' and v['name']=='psw_black'and v['op']in(12,14)]
  h=[v for v in rows('https') if x<=v['t']<y and v.get('host')=='hb.pghb.app']
  pp={}
  for dest in ('wan4','wan6','gateway4','gateway6'):
   subset=[p for p in ping if p['target']==dest and x<=p['start']and p['t']<=y]
   pp[dest]=len(subset);pp[dest+'_lost']=sum(not p['ok']for p in subset)
  return dict(run=label,stage=n,start=relative(x),seconds=rnd(y-x),**pp,probes=len(probes),missing=sum(not r['arrived']for r in probes),noecho=sum(not r['echo'] for r in probes),route_mismatch=sum(r['mismatch']for r in probes),proxy=sum(r['via']=='proxy'for r in probes),direct=sum(r['via']=='direct'for r in probes),pages=len(s),page_failed=sum(t.get('code')!=204 for t in s),addresses=len({t['ip']for t in s if 'ip'in t}),set_events=len(e),hb=len(h),hb_fail=sum(t.get('status')!=200 for t in h),persist=sum('tag'in t for t in kept),persist_late=sum('tag'in t and not t.get('ok') for t in kept),persist_error=sum('error'in t for t in kept),persist_missing=sum('tag'in t and not rec[t['tag']]for t in kept))
 results['traffic']=[get(*row)for row in [('all',a,b),*windows]]
 states=inwin('state-index');fw=inwin('kernel');locks=inwin('locks')
 for r in fw:
  r['absent']=[k for k,v in r['ifaces'].items()if not v]
 results['kernel']={'samples':len(fw),'max_gaps':gaps(fw),'read_ms':summary(1000*(r['t']-r['start'])for r in fw),'missing':dict(Counter(z for x in fw for z in x['absent'])),'missing_table':sum(not x['ifaces']for x in fw)}
 def counters(row):
  d={}
  for line in row['drops']:
   m=re.search('packets ([0-9]+).*proxy-guard:([a-z_]+)',line)
   if m:d[m[2]+('_out'if 'oifname'in line else '_in')]=int(m[1])
  return d
 if fw:
  u,v=counters(fw[0]),counters(fw[-1])
  results['kernel']['counter_delta']={k:v.get(k,0)-u.get(k,0)for k in sorted(set(u)|set(v))}
 results['decision']=dict(Counter(str(r.get('enforcement'))for r in inwin('status') for r in [r['value']]))
 def groups(filtered):
  return [(k,list(v))for k,v in itertools.groupby(filtered,key=lambda r:r['name'])]
 results['locks']={'samples':len(locks),'gap_ms':summary(t['worst_ms']for t in locks if t.get('n')),'observations':dict(Counter(str((n,md,c,','.join(cmd)))for r in locks for n,md,p,c,cmd,w in r['holders']))}
 results['status']={}
 for fname in ('status.json','fast.json','heartbeat.json'):
  filt=[x for x in states if x['name']==fname]
  w=[];last=None
  for x in filt:
   z=x.get('lease_write') or {}
   if z and z!=last:w.append(z)
   last=z
  results['status'][fname]=dict(n=len(filt),phases=dict(Counter(z.get('phase')for z in filt)),writes=dict(Counter((z.get('result')or '?')+('-withdraw' if z.get('revocation')else '-grant') for z in w)),max_lock_wait_ms=max([z.get('lock_wait_ms',0)or 0 for z in w]+[0]),pending=sum(bool(z.get('passwall_path_pending'))for z in filt),elements=sum(bool(z.get('passwall_elements_since'))for z in filt))
 audit=inwin('path-audit')
 results['path']={'samples_on_change':len(audit),'token_diff':sum(x.get('match')==False for x in audit),'closed':sum((x.get('decision')or{}).get('closed')==True for x in audit),'audited':list(dict.fromkeys((x.get('decision')or{}).get('updated')for x in audit)),'full_requests_observed':sum(x['requested']and (not i or not audit[i-1]['requested']) for i,x in enumerate(audit))}
 events=inwin('events')
 results['netlink']={}
 for s in ['healthy_ifaces','heartbeat_ifaces','service_ifaces']:
  evs=[r for r in events if r['name']==s and r['table']=='proxy_guard']
  adds=[v for v in evs if v['op']==12]
  results['netlink'][s]={'op_count':dict(Counter(z['op']for z in evs)),'renewal_intervals':gaps(adds)}
 notes=[]
 def note(t,source,event,detail):
  notes.append(dict(run=label,t=relative(t),uptime=rnd(t),stage=window(t),source=source,event=event,detail=detail))
 for x in milestones:note(x['t'],'clock',x['step'],x.get('window',''))
 for r in rows('nft-event'):
  if re.search(r'inet proxy_guard (healthy_times|healthy_ifaces|heartbeat_ifaces|service_ifaces)|inet passwall psw_(black|gfw)',r['text']):note(r['t'],'nft',r['text'].split()[0],r['text'])
 for r in audit:note(r['t'],'path','match' if r.get('match')else 'mismatch',json.dumps(r,separators=(',',':'),ensure_ascii=False))
 prev={}
 for r in states:
  k=r['name'];w=r.get('lease_write')or{}
  if k not in ('status.json','fast.json','heartbeat.json'):continue
  desc=(r.get('phase'),r.get('probe_waiting'),r.get('passwall_path_pending'),r.get('passwall_elements_since'),r.get('passwall_probe_after'),r.get('holding'),r.get('successes'),r.get('gate_pending'),r.get('allowed'),r.get('reason'),w)
  if desc!=prev.get(k):note(r['t'],k,r.get('phase'),json.dumps(r,ensure_ascii=False,separators=(',',':')))
  prev[k]=desc
 for r in fw:
  if r['absent']:note(r['t'],'kernel','missing',str(r['absent']))
 for r in locks:
  if r['holders']:note(r['t'],'locks','held',str(r['holders']))
 for r in rows('https'):
  if r['host']=='hb.pghb.app':note(r['t'],'heartbeat',r.get('status'),r['path'])
 for r in ping:
  if a<=r['start']<b and not r['ok']:note(r['start'],'ping','loss',r['target'])
 for r in data:
  if not r['arrived'] or not r['echo'] or r['mismatch']:note(a+r['t'],'traffic',r['tag'],str(r))
 for r in vis:
  if r.get('code')!=204:note(r['start'],'page','error',str(r))
 export(label+'-timeline.csv',sorted(notes,key=lambda r:r['t']))
 results['collect']={'errors':rows('logger-errors')[:12],'observer_errors':rows('observe-err')[:12],'trace':rows('trace'),'pcap':rows('pcap-exit'),'system_bytes':(d/'syslog-all.log').stat().st_size,'counters':{k:len(rows(k))for k in ('state-history','state-index','file-events','kernel','rpc-full','events','nft-event','router-load','product-events','locks','dns-activity','https','tls-errors','timing')},'journals':{z.name:z.stat().st_size for z in d.glob('journal-*')},'guest_timing_gaps':summary(r['gap']for r in inwin('timing'))}
 results['collect']['trace_errors']=sum(1 for r in rows('logger-errors'))
 states_by_kind=Counter((v.get('name'),v.get('phase'))for v in states)
 print(label,ident,results['traffic'][0])
 print('Kernel',results['kernel'],'health',results['status']['status.json'],'errors',results['collect']['errors'][:1],results['collect']['observer_errors'][:1])
 print('reviews',[(r['key'],r['seen'])for r in results['checks']['review']])
 write(label+'-score.json',results)
 return results
if __name__=='__main__':
 results=[analyze(x)for x in sys.argv[1:]]
 export('traffic.csv',[row for r in results for row in r['traffic']])
