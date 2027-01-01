"""Map recorded flows to event windows, excluding boundary-straddling groups."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from review import rows,Q,read,compact
import itertools,json,collections
ALL=json.loads(read(Q/'net/analysis.json'))
res={}
for name,v in ALL.items():
 if v['status']!='executed':continue
 base=Q/v['path'];dev=base/v['platform'];paired=v['scenario']=='bootpair'
 ctrl=dev/'evidence';eth=base/'peer'/'evidence' if paired else ctrl
 snap=rows(ctrl,'snapshots');pk=rows(eth,'samples');seq=rows(eth,'sent')
 events=rows(ctrl,'milestones');replies=rows(eth,'https-begin');reports=rows(ctrl,'transitions')
 result=res[name]={}
 result['checks']=[z['key'] for z in rows(ctrl,'checks')+(rows(eth,'checks')if paired else [])]
 result['appointments']=[]
 for x in snap:
  s=x['state']
  result['appointments'].append(dict(key=x['key'],t=round(x['t'],3),mode=s.get('mode'),decision=s.get('enforcement'),reasons=s.get('block_reasons'),reason=s.get('reason'),verified=s.get('permit',{}).get('verified'),remaining=s.get('permit',{}).get('remaining_seconds'),schedule=(s.get('schedule')or{}).get('active'),release=s.get('package_release')))
 result['transactions']=rows(ctrl,'setup')
 if paired:result['boot_ids']=[read(dev/k).strip() for k in ('bootid.txt','bootid-next.txt')]
 source=rows(eth,'arrivals')
 out=collections.defaultdict(set)
 for g in source:
  if g['tag'].startswith(('QA2-run','QA2-keep')):continue
  out[g['tag'].rsplit('-',1)[-1]].add(g['source'])
 result['sources']={k:sorted(v)for k,v in out.items()}
 result['markers']=[z for z in rows(eth,'milestones')if z['step'] in ('scheduled:plan','fixture:response','one-both','sustained-both','fw4-begin','fw4-reload','end-observation','wire-active','wire-finished','service-stop','service-start','service-off-complete','stop-client','start-client')]
 windows=[]
 if not paired:
  for label,group in itertools.groupby(reports,key=lambda z:z['label']):
   g=list(group)
   windows.append([label,g[0]['began'],g[-1]['t']])
 else:
  t=result['markers']
  if t:windows.append(['entire-watch',next(x['t']for x in t if x['step']=='wire-active'),next(x['t']for x in t if x['step']=='wire-finished')])
 result['windows']=[]
 for label,a,b in windows:
  keep=[z for z in rows(eth,'keep') if a<=z['t']<=b]
  new=[z for z in seq if a<=z['start']and z['t']<=b]
  req=[z for z in replies if a<=z['t']<=b]
  decision=[z for z in reports if a<=z['t']<=b]
  firstblock=next((r for r in decision if r['verdict']=='blocked'),None)
  firstallow=next((r for r in decision if r['verdict']=='allowing'),None)
  recovered=next((r for r in decision if firstblock and r['verdict']=='allowing' and r['t']>firstblock['t']),None)
  cut=[g['start']for g in new if not any(r['echo']for r in g['probes'])]
  cause=compact('/'.join(r.get('causes')or[]) for r in decision if r['verdict']=='blocked')
  result['windows'].append(dict(label=label,start=round(a,2),end=round(b,2),seconds=round(b-a,2),flow_replies=compact(sum(x['echo']for x in g['probes'])for g in new),tcp_keep_success=compact(z.get('ok')==True for z in keep),cut_window=[round(t-a,2) for t in (cut[0],cut[-1])]if cut else None,http_requests=compact(z['host']+' '+str(z['status'])+' delay '+str(z['delay']) for z in req),verdict=compact(z['verdict']for z in decision),cause=cause,first_block=round(firstblock['t']-a,2) if firstblock else None,first_allow=round(firstallow['t']-a,2)if firstallow else None,first_after_block=round(recovered['t']-a,2)if recovered else None))
(Q/'net/timing.json').write_text(json.dumps(res,ensure_ascii=False,indent=1)+'\n')
