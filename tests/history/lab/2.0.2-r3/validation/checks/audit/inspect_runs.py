if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,collections,json,hashlib,statistics as stats
def sha(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def report(n,table):
 with (P('report')/(n+'.tsv')).open('w',encoding='utf-8-sig') as f:
  w=csv.DictWriter(f,list(table[0]),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(table)
def f(x):return round(x,3)if x!=None else None
def first(a):return next(iter(a),None)
def data_paths():
 # Include the original r2 controls exactly once. Do not pool first and final r3 trials.
 return sorted(p for p in P('../runs').glob('*/case.json') if json.loads(p.read_text())['variant']=='r2')+sorted(P('runs').glob('*/case.json'))
def runs():
 output=[];logs=[];wires=[];checks=[];moments=[];details=[]
 for p in data_paths():
  d=json.loads(p.read_text());k=d['code'];v=d['variant'];e=p.parent/'ow25/evidence'
  def r(n):return [json.loads(x) for x in (e/(n+'.jsonl')).read_text().splitlines() if x]if (e/(n+'.jsonl')).exists()else []
  apk=next(P(v,'kit').glob('*.apk'))
  verify=e.parent/'verify.txt';installed=verify.read_text()if verify.exists()else ''
  valid=sha(apk)in installed and ('2.0.2-'+v+' ')in installed
  ck=r('checks');failed=[x['key']for x in ck if x['result']!='ok']
  logs.append(dict(case=k,run=p.parent.name,result=d['result'],packageOK=bool(installed and valid),checks=len(ck),mismatches=','.join(failed),started=d['started'],finished=d.get('finished'),apk=sha(apk),runner=d.get('runner','')))
  if d['result']!='executed':continue
  assert valid
  for row in ck:checks.append(dict(case=k,**row))
  rate=int(d['args'][4]);ev=r('milestones');files=r('file-events');nft=r('events');beacon=r('beacon');reply=r('arrivals');hb=[x for x in r('https-begin')if x['host']=='hb.pghb.app']
  arrival={x['tag']:x for x in reply}
  assert len([ev0 for ev0 in ev if ev0['step']=='reload-start'])==int(d['args'][3])
  for go in [x for x in ev if x['step']=='reload-start']:
   n=go['n'];start=go['t'];z=next(x['t']for x in ev if x['step']=='reload-end' and x['n']==n)
   end=z+16.8
   if k.endswith('fault'):end=next(x['t']for x in ev if x['step']=='series-end')
   def mid(t,key='t',extra=0):return [x for x in t if start-extra<=x[key]<end]
   def rel(x):return f(x-z)if x is not None else None
   fs=mid(files)
   ss=[x for x in fs if x['name']=='status.json']
   pending=first(x['t']for x in ss if x['value'].get('passwall_path_pending'))
   floors=sorted(set(x['value']['passwall_probe_after']for x in ss if x['value'].get('passwall_probe_after',0)>=start))
   floor=floors[-1] if floors else None
   observed={x['value']['started_uptime']:x['value']for x in fs if x['name']=='heartbeat.json'and 'started_uptime'in x['value']}
   starts=sorted(t for t in observed if floor and t>=floor)
   h=first(starts);wait=f(h-floor) if h else None
   good=first(observed[t]['checked_uptime']for t in starts if observed[t].get('allowed')and observed[t].get('phase')=='healthy')
   events=mid(nft,'recv')
   def permit(name):
    x=[j for j in events if j['table']=='proxy_guard' and j['name']==name+'_ifaces']
    removed=[j['recv']for j in x if j['op']==14 and not any(y['op']==12 and y['recv']==j['recv'] for y in x)]
    grant=first(j['recv']for j in x if j['op']==12 and removed and j['recv']>removed[-1])
    return first(removed),grant
   a,b=permit('healthy');c,g=permit('service')
   pending_times=[x['t']for x in ss if x['value'].get('passwall_path_pending')]
   rapid=[x for x in mid(hb)if x['t']>= (floor or start)]
   for t in sorted(observed):
    if observed[t]['checked_uptime']<start:continue
    row=observed[t]
    moments.append(dict(case=k,round=n,floor=rel(floor),started=rel(t),completed=rel(row.get('checked_uptime')),phase=row.get('phase'),allowed=row.get('allowed'),successes=row.get('successes'),failures=row.get('failures'),eligible=floor and t>=floor))
   spans={};bad=0;hit=0;leak=0;tbad=0;premature=0
   for ip in ('4','6'):
    a1=sorted([x for x in mid(beacon,'t0',1) if x['v']==ip],key=lambda x:x['t0'])
    a2=mid(r('tcp'+ip),'t0',1)
    lost=[x for x in a1 if not x['ok']]
    back=first(x['t0'] for x in a1 if x['ok']and lost and x['t0']>lost[-1]['t0'])
    span=f(back-lost[0]['t0'])if back else (None if lost else 0)
    spans[ip]=span
    for proto,y in [('udp',a1),('tcp',a2)]:
     bads=[x for x in y if not x['ok']]
     origins=collections.Counter(arrival[x['tag']]['source'] for x in y if x['tag']in arrival)
     unexpected=sum(count for addr,count in origins.items() if addr not in ('9.9.9.20','9.9.9.9','2001:4860:99::20','2001:4860:99::9'))
     # TCP t0 is before connect(). Use the receiver and echo timestamps,
     # since the SYN may be retransmitted after permission returns.
     early=sum(1 for x in y if floor and good and x['ok'] and floor<=x['reply']<good)
     received=sum(1 for x in y if floor and good and x['tag'] in arrival and floor<=arrival[x['tag']]['t']<good)
     leak+=unexpected;premature+=early
     if proto=='udp':bad+=len(bads);hit+=len(y)
     else:tbad+=len(bads)
     wires.append(dict(case=k,round=n,ip=ip,protocol=proto,total=len(y),lost=len(bads),seen=sum(origins.values()),unexpected=unexpected,origins=str(dict(origins)),firstLost=rel(bads[0]['t0'])if bads else None,back=rel(back)if proto=='udp'else None,span=span if proto=='udp'else None,earlyEcho=early,earlyDelivery=received))
   after=first(x['paths']for x in r('samples')if x['key']=='after'+str(n))
   output.append(dict(case=k,round=n,cycle=rate,command=f(z-start),pending=rel(pending),audits=len(floors),lastFloor=rel(floor),newBeat=rel(h),wait=wait,good=rel(good),healthOff=rel(a),serviceOff=rel(c),healthOn=rel(b),serviceOn=rel(g),udp4=spans['4'],udp6=spans['6'],counts=hit,lost=bad,tcpLost=tbad,unexpected=leak,earlyEcho=premature,beats=len(rapid),errors=sum(x['status']!=200 for x in rapid),paths=','.join(after or [])))
   if k.endswith('fault'):
    for x in sorted([*mid(ev,extra=2),*mid(hb,extra=3),*mid(r('https'),extra=3),*mid(r('samples'),extra=1)],key=lambda x:x['t']):
     details.append(dict(t=rel(x['t']),step=x.get('step',x.get('key','request' if 'delay'in x else 'response')),flag=x.get('flag'),response=x.get('status'),paths=','.join(x.get('paths',[]))))
 report('runs',logs)
 for name,arr in [('timing',output),('probes',wires),('checks',checks),('heartbeats',moments),('fault',details)]:
  if arr:report(name,arr)
 agg=[]
 for k in sorted(set(x['case'] for x in output)):
  t=[x for x in output if x['case']==k]
  med=lambda name: f(stats.median(y for y in (x[name] for x in t) if y!=None)) if any(x[name]!=None for x in t)else None
  print(k,'wait',[x['wait'] for x in t],'udp4',[x['udp4']for x in t], 'early/direct',sum(x['earlyEcho']+x['unexpected']for x in t),'bad checks',[d['mismatches']for d in logs if d['case']==k and d['mismatches']])
  agg.append(dict(case=k,rounds=len(t),median_wait=med('wait'),median_udp4=med('udp4'),median_udp6=med('udp6'),early=sum(x['earlyEcho']for x in t),unexpected=sum(x['unexpected']for x in t)))
 if agg:report('groups',agg)
if __name__=='__main__':runs()
