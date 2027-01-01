if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from collections import Counter, defaultdict
from pathlib import Path as P
import hashlib,json,math,os,csv,re,sys,statistics as S
here=P.cwd()
U=P(os.environ['W'])
T=P(os.environ['T'])
V=P(os.environ['V'])
R=P(os.environ['R'])
final='--final' in sys.argv
def js(d):return json.loads(d.read_text())
def lines(p):return list(map(json.loads,p.read_text().splitlines()))if p.exists()else[]
def read(p,sep='\t'):return list(csv.DictReader(p.open(),delimiter=sep))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ms(ns):return round(ns/1e6,6)
def pc(v):return sorted(v)[math.ceil(len(v)*.95)-1]
def wr(name,data):
 if not data:return
 with (P('net/report')/(name+'.tsv')).open('w')as f:
  w=csv.DictWriter(f,fieldnames=list(data[0].keys()),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(data)
def status(a,b):return 'invalid' if a>b else 'late' if a>40 else 'gap' if b>40 else 'ok'
def yes(x):return x if x else ''
def sched_summary(t,cut,watch,rows):
 spans=defaultdict(list);tasks=defaultdict(list)
 for a in rows:
  if int(a[2])==watch or int(a[0])<t-15000000:continue
  if int(a[0])<=cut:tasks[a[2]].append(a)
  if int(a[0])>=t and a[3]=='D' and a[8]=='44':
   spans[a[2],a[5],a[6],a[7]].append(a)
 best=max(spans.values(),key=lambda slot:int(slot[-1][0])-int(slot[0][1]),default=[])
 wait=max([int(s[-1][6])-int(s[0][6])for s in tasks.values()]or[0])
 if not best:return dict(tid='',dcount=0,first='',last='',dspan=0,proto='',schedwait=ms(wait),sends=0)
 x=best[0];y=best[-1]
 protocol=Counter((r[11]+'b/'+r[12])for r in best if len(r)>12)
 return dict(tid=x[2],dcount=len(best),first=ms(int(x[0])-t),last=ms(int(y[0])-t),dspan=ms(max(0,int(y[0])-int(x[1]))),proto=','.join(protocol),schedwait=ms(wait),sends=sum(len(s) for s in spans.values()))
builds={'7':P(os.environ['R7'])/'candidate','8':P('candidate')}
hashes={k:sha(next(v.glob('*.ipk')))for k,v in builds.items()}
for k,v in builds.items():
 assert hashes[k]==(v/'SHA256SUMS').read_text().split()[0]==js(v/'result.json')['sha256']
runners=[];runnercpu=[];issues=[];joint=[];cost=[]
runs=[];failed=[];cases=[];partial=[];tr=[];raw=[];wires=[];power=[];sampledigests=set();outstanding=[];nft=[];waiters=[];members=[]
def sealed(p,c):
 k=p.parent.name[-8:]; m=c['ow24'];a=m['command'];dev=[a[i+1]for i,z in enumerate(a)if z=='-netdev']
 assert a[0]=='qemu-system-x86_64'and'-nodefaults'in a and'accel=kvm'in a[a.index('-machine')+1]and a[a.index('-smp')+1]=='3'and a[a.index('-m')+1]=='2050'
 assert a.count('-nic')==1 and a[a.index('-nic')+1]=='none' and len(dev)==1 and dev[0].startswith('stream,')and dev[0].endswith('addr.type=unix,addr.path='+str(here/'vm/staging'/k/'link'))
 assert all(not P(x).stat().st_mode&0o222 for x in m['base_chain'])
 assert m['boot']and m['exit']==0 and not m.get('stop_note')and m['stopped']>m['started']and not c.get('stop_error')
 assert not (here/'vm/staging'/k).exists() and not(U/'machine'/k).exists()
 return k
def info(p):
 c=js(p); name=c.get('label',c['scenario'])
 if c['result']=='in-progress':
  outstanding.append(name);return
 k=sealed(p,c);m=c['ow24'];s=c['script'];q=p.parent/'ow24';d=q/'evidence'
 ok=c['result']=='executed'
 runs.append(dict(label=name,id=k,type=s,client=c['client'],result=c['result'],pid=m['pid'],package=c.get('ipk',''),duration=round(m['stopped']-m['started'],2),isolated=True,clean=True,sha256=sha(p)))
 if c['client']=='none':
  if c['scenario'].startswith('close'):
   n=sum(1 for l in (d/'log.txt').read_text().splitlines()if l and l[0].isdigit())
   if ok:assert c['verified']and n==int(c['rounds'])*24
   else:assert n==0
  return
 version=c['variant'][-1];assert version==name[-1]
 pkgh=hashes[version];manifest=js(builds[version]/'files.json')['luci-app-proxy-guard']['files']
 assert c['variant']=='2.1.0-r'+version and c['client']=='p2s'and c['fw']=='ow24'and c['ipk']==pkgh and c['scenario']=='tproxy-candidate'
 assert '24.10.8' in (q/'base.txt').read_text() and '6.6.144'in(q/'base.txt').read_text()
 assert c['kit']['luci-app-proxy-guard_2.1.0-'+version+'_x86_64.ipk']==pkgh
 packages=(d/'packages-after').read_text()
 for b in ['luci-app-proxy-guard - 2.1.0-'+version,'luci-app-passwall2 - 26.12.1-r1','sing-box - 1.14.11']:assert b+'\n' in packages
 for fn in ['proxy_guard_native.so','proxy-guard-core','proxy_guard_observe.so','fast-watch.uc','fast-state.uc']:
  hh=next(val for f,val in manifest.items() if f.endswith('/'+fn))
  assert hh in (q/(fn+'.txt')).read_text()
 for rel,h in c['kit'].items():
  if rel.startswith('guest/'):
   path=P('vm',s,'client')/P(rel).relative_to('guest')
   if not ok and rel=='guest/measure.py' and h!=sha(path):path=P('net/initial',s,'measure.py')
   assert h==sha(path),(k,rel)
 log=lambda n:lines(d/(n+'.jsonl'))
 trows=lambda n:{x['trial']:x for x in log(n)}
 prio={a['phase']:a for a in log('priorities')}
 if ok and s=='qoffset':
  # Keep all short-window observations, compare both revisions again with the same longer observer.
  bad=[v for v in log('tracer') if v['returncode']!=0]
  if k in ('295ee1f5','db109437'):
   trial={'295ee1f5':'09-core','db109437':'05-core'}[k]
   assert [(a['trial'],a['returncode']) for a in bad]==[(trial,27)]
   assert (d/(trial+'-timeline.tsv')).read_text().splitlines()[0].endswith('pidfd_ready_ns 0')
  else:assert name=='delayed7' and not bad
  assert len(log('after'))==len(log('tracer'))==24
  assert all(t['rc']==0 and t['holding'] and t['trip']>t['old'] and 'br-lan' not in t['gate'] for t in log('after'))
  runs[-1]['result']='supplement'
  c['error']='short trace ended on '+bad[0]['trial'] if bad else 'short observer baseline'
  ok=False
 if not ok:
  failed.append(dict(label=name,id=k,err=str(c['error'])[:260].replace('\n',' '),tag=s))
  for f in sorted(d.glob('*-measure.json')):
   if not f.stat().st_size:continue
   r=js(f);t=r['kill_ns'];lo=ms(max(z['last_tx']for z in r['paths'].values())-t);hi=ms(max(z['first_missing_tx']for z in r['paths'].values())-t)
   assert r['signal_done_ns']>=t and r['exit_ns']>=t and r['flush_ns']>=t
   assert set(r['paths'])=={'tcp4','tcp6','udp4','udp6'} and all(z['holes']==0 and z['sent']-z['last']>12 for z in r['paths'].values())
   partial.append(dict(label=name,id=k,trial=f.name[:-13],lo=lo,hi=hi,verdict=status(lo,hi),sha=sha(f)))
  return
 assert c['verified']
 val=prio['startup']['nice']
 assert val==0
 for x in log('runner_issue'):issues.append(dict(label=name,**x))
 rawcpu={}
 for x in log('runner'):
  assert x['nice']==val
  rawcpu[x['role'],x['tag']]=x
  nls=x['sockets'];runners.append(dict(label=name,**x,count=len(nls)))
 for phase in ('idle','loaded'):
  for role in sorted(set(n for n,t in rawcpu)):
   a=rawcpu.get((role,phase+'-first'));b=rawcpu.get((role,phase+'-last'))
   if not a or not b:continue
   assert a['pid']==b['pid'] and a['started']==b['started']
   elapsed=(b['stamp']-a['stamp'])/1e9;cpu_self=(b['self_ns']-a['self_ns'])/1e9
   child=(b['children']-a['children'])/a['hz']
   assert elapsed>=39.9 and min(cpu_self,child)>=0
   ns1=set(z[2]for z in a['sockets']);ns2=set(z[2]for z in b['sockets'])
   runnercpu.append(dict(label=name,role=role,phase=phase,elapsed=round(elapsed,6),self_cpu=round(100*cpu_self/elapsed,6),child_cpu=round(100*child/elapsed,6),total=round(100*(cpu_self+child)/elapsed,6),before=len(ns1),after=len(ns2),same=len(ns1&ns2)))
 for tag,r in prio.items():
  assert len(r['states'])>=2 and all(a[2:]==[val,0,0]for a in r['states'])and r['nice']==val and r['states'][0][0]==r['main'],(name,tag)
 if log('overhead'):
  sched=log('scheduler')
  assert len(sched)==2 and [z['label']for z in sched]==['idle','loaded']
  for x,y in zip(log('overhead'),sched,strict=True):
   assert x['watcher']==y['process']==prio['startup']['main']
   assert x['gate']and x['stable']==x['samples']==401 and x['span_ns']>=39900000000
   assert y['first']and y['last'] and all(z[1:]==[val,0,0]for z in y['first']+y['last'])
   period=js(d/('cpu-'+x['label']+'.json'));assert len(period)==401
   assert all(not z['holding'] and z['trip']==period[0]['trip']and min(z['watch']['managers'],z['watch']['cores'])>=1 for z in period)
   if x['label']=='loaded':
    assert y['busy']>95
    load=log('cpuload');assert len(load)==1 and len(load[0]['info'])==6
    for ln in load[0]['info']:
     a,b,spent,suc=ln.split();assert suc=='True'and float(a)<period[0]['t']*1e-9<period[-1]['t']*1e-9<float(b)and float(spent)>0
   power.append(dict(label=name,id=k,nice=val,kind=x['label'],cpu=round(x['percent'],6),cpu_ns=x['cpu_ns'],duration_ns=x['span_ns'],busy=round(y['busy'],6),steady=x['stable']))
 pre,aft,cpu,ctr,trace=map(trows,['pretrial','after','cpu','counters','tracer'])
 assert pre.keys()==aft.keys()==ctr.keys()==trace.keys()==cpu.keys()
 assert set(pre)|{'startup'}==set(prio)
 assert len(pre)==len(list(d.glob('*-measure.json')))
 assert len(pre)==dict(defaults=20,cross=24,renewals=12,extra=20,qwire=24,offsetlong=24)[s],(name,len(pre))
 for trial,u in sorted(pre.items()):
  role=trial.split('-')[-1];fp=d/(trial+'-measure.json');r=js(fp);pid=r['pid'];t=r['kill_ns'];sig=r['signal_done_ns']
  assert u['pid']==pid and pid in u['bindings'] and u['watcher']==prio[trial]['main'] and trace[trial]['returncode']==0
  if role=='manager':assert pid in u['managers'] and u['core'] in u['bindings'] and pid!=u['core'] and u['core']==pre[trial.replace('manager','core')]['pid']
  else:assert pid==u['core']
  assert sig>=t and r['flush_ns']>=t
  mv=cpu[trial];assert mv['jobs']==len(mv['info'])==6
  for ln in mv['info']:
   a,b,spent,suc=ln.split();assert suc=='True'and float(a)<t*1e-9<r['exit_ns']*1e-9<float(b)and float(spent)>0
  st=aft[trial]
  assert st['rc']==0 and st['holding'] and st['trip']>st['old']and st['last'][role]and 'br-lan'not in st['gate'] and 'service_ifaces'in st['gate']
  assert any(re.search('packets [1-9]',line) for line in ctr[trial]['lines'])
  flows=r['paths'];assert set(flows)=={'tcp4','tcp6','udp4','udp6'}
  for net,b in flows.items():
   assert b['last']>=35 and b['holes']==0 and b['sent']-b['last']>12 and b['last_tx']<b['first_missing_tx']<b['end_tx'] and b['end_tx']>r['flush_ns']+130000000
   wires.append(dict(label=name,id=k,trial=trial,nice=val,stream=net,last_tx=ms(b['last_tx']-t),last_rx=ms(b['last_rx']-t),first_missing=ms(b['first_missing_tx']-t),end=ms(b['end_tx']-t),sent=b['sent'],through=b['last'],holes=b['holes']))
  lo=ms(max(b['last_tx']for b in flows.values())-t);hi=ms(max(b['first_missing_tx']for b in flows.values())-t)
  hd=(d/(trial+'-timeline.tsv')).read_text().splitlines();h=hd[0].split();assert int(h[4])==pid and int(h[2])==u['watcher']
  ready=ms(min(int(h[6]),r['exit_ns'])-t);assert ready>=0
  rows=[l.split()for l in hd[2:]if l.strip()]
  sw=sched_summary(t,r['flush_ns'],u['watcher'],rows)
  # Use the monotonic timestamps of CPU counters for every watcher TID.
  # The window begins before SIGKILL and extends past withdrawal.
  samples=defaultdict(list)
  for line in rows:
   if t-110000000<=int(line[0])<=t+210000000:samples[line[2]].append(line)
  ts=[];executed=0;active=0
  for tid,rr in samples.items():
   beginrows=[l for l in rr if int(l[0])<=t-50000000];et=[l for l in rr if int(l[0])>=t+130000000]
   if not beginrows or not et:continue
   first=beginrows[-1];last=et[0];elapsed=int(last[0])-int(first[0]);spent=int(last[5])-int(first[5])
   if elapsed>0 and spent>=0:ts.append(elapsed);executed+=spent;active+=1
  if ts:cost.append(dict(label=name,trial=trial,id=k,threads=active,measured_ns=int(S.median(ts)),cpu_ns=executed,cpu=round(100*executed/S.median(ts),5)))
  if hi>40 or sw['dspan']>1 or s in ('cross','renewals','extra'):
   for l in rows:
    if int(l[0])>=t-17000000 and int(l[0])<=r['flush_ns']+15000000:
     tr.append(dict(id=k,label=name,trial=trial,ms=ms(int(l[0])-t),end=ms(int(l[1])-t),tid=l[2],state=l[3],cpu=l[4],cpu_ns=l[5],sched_ns=l[6],switches=l[7],syscall=l[8],size=l[11]if len(l)>11 else '',protocol=l[12]if len(l)>12 else ''))
  scenario='ordinary';ws=we=cs=ce=closetime=overlap=renew=closenear=readlag=''
  if s in ('qwire','offsetlong'):
   a={key:int(x)for key,x in read(d/f'query-{pid}.tsv',' ')[0].items()};assert a['rev']==int(version)
   assert a['write_start']<=a['write_end']<=t and a['write_end']<=a['query_start']<=a['query_end']
   assert (a['before'],a['after'])==((6,5) if version=='8'else(2,2))
   scenario='policy_'+str(a['delay'])
   ws=ms(a['write_start']-t);we=ms(a['write_end']-t)
   joint.append(dict(id=k,trial=trial,role=role,version=version,lag=a['delay'],write_done=we,query_begin=ms(a['query_start']-t),query_end=ms(a['query_end']-t),read_cpu=ms(a['cpu']),lo=lo,hi=hi,status=status(lo,hi),afterlo=round(lo-ready,6),afterhi=round(hi-ready,6),afterstatus=status(lo-ready,hi-ready)))
  if s=='cross':
   a={key:int(x) for key,x in read(d/f'peer-{pid}.tsv',' ')[0].items()};mode=a['mode']
   scenario=['control','write_keep','write_close','write_query_close'][mode]
   ws=ms(a['write_start']-t);we=ms(a['write_end']-t)
   assert ws<=we<=0
   if mode>=2:
    cs=ms(a['close_start']-t);ce=ms(a['close_end']-t);closetime=round(ce-cs,6)
    assert ce>=cs>=we
    overlap=round(max(0,min(ce,hi)-max(0,cs)),6)
    if sw['first']!='':closenear=round(max(0,min(ce,sw['last'])-max(cs,sw['first'])),6)
   else:assert a['close_start']==a['close_end']==0
  if s in ('renewals','extra'):
   scenario='after_renewal'if s=='renewals' else 'observe'
   notices=read(d/f'notices-{pid}.tsv',' ')
   service=[]
   for rr in notices:
    row={key:int(z)for key,z in rr.items()}
    stamp=ms(row['stamp']-t)if row['stamp']else ''
    rd=ms(row['read']-t)
    nft.append(dict(label=name,id=k,trial=trial,read=rd,queued=stamp,op=row['op'],set_id=row['kind'],port=row['port'],seq=row['seq']))
    if row['kind']==1:service.append((row['op'],rd,stamp))
   adds=[a for a in service if a[0]==12 and a[1]<=0]
   if adds:
    renew=-adds[-1][1];readlag=round(adds[-1][1]-adds[-1][2],6)if adds[-1][2]!=''else ''
   if s=='renewals':assert adds and renew>=0,(name,trial,service)
   assert any(op==14 and rd>=0 for op,rd,_ in service),(name,trial,service)
   assert not any(op==12 and rd>0 and rd<=ms(r['flush_ns']-t)+130 for op,rd,_ in service),(name,trial,service)
  if s=='extra':
   for line in (d/f'waiters-{pid}.tsv').read_text().splitlines():
    z=line.split()
    if z[0]=='T':waiters.append(dict(label=name,id=k,trial=trial,when=ms(int(z[1])-t),pid=z[2],tid=z[3],state=z[4],syscall=z[5],fd=z[6],task=' '.join(z[7:])))
    if z[0]=='F':members.append(dict(label=name,id=k,trial=trial,when=ms(int(z[1])-t),pid=z[2],fd=z[3],port=z[5],task=' '.join(z[6:]),target=int(z[2])==pid))
  digest=sha(fp);assert digest not in sampledigests;sampledigests.add(digest)
  cases.append(dict(version=version,label=name,id=k,script=s,nice=val,trial=trial,role=role,mode=scenario,kill_ns=t,signal=ms(sig-t),lo=lo,hi=hi,status=status(lo,hi),pidfd=ready,afterlo=round(lo-ready,6),afterhi=round(hi-ready,6),afterstatus=status(lo-ready,hi-ready),delete=ms(r['flush_ns']-t),write_begin=ws,write_end=we,close_begin=cs,close_end=ce,close_ms=closetime,overlap=overlap,during=closenear,renew_prior=renew,notify_lag=readlag,source=(st.get('lease')or{}).get('source',''),**sw,hash=digest))
for p in sorted(P('net/runs').glob('*/case.json')):info(p)
for key,r in [('inventory',runs),('cases',cases),('cpu',power),('paths',wires),('samples',tr),('notifications',nft),('waiters',waiters),('members',members),('not-paired',failed),('partial',partial)]:wr(key,r)
print('success',Counter(x['script']for x in cases),'power',len(power),'not-paired',[x['label']for x in failed],'active',outstanding)


totals=[]
def sumset(tag,ls):
 if not ls:return
 highs=[x['hi']for x in ls];after=[max(x['afterhi'],0)for x in ls];worst=max(ls,key=lambda x:x['hi'])
 v=dict(group=tag,n=len(ls),median=round(S.median(highs),6),p95=pc(highs),maximum=max(highs),ok=sum(x['status']=='ok'for x in ls),late=sum(x['status']=='late'for x in ls),gap=sum(x['status']=='gap'for x in ls),after95=pc(after),aftermax=max(after),afterlate=sum(x['afterstatus']=='late'for x in ls),aftergap=sum(x['afterstatus']=='gap'for x in ls),D5=sum(x['dspan']>=5 for x in ls),Dmax=max(x['dspan']for x in ls),Dclose5=sum((x['during']or 0)>=5 for x in ls),type96=sum('96b/12'in x['proto']for x in ls),wait95=pc([x['schedwait']for x in ls]),watchwaitmax=max(x['schedwait']for x in ls),worst=worst['label']+'-'+worst['trial'])
 assert v['n']==v['ok']+v['late']+v['gap']
 totals.append(v)
for v in ('7','8'):
 allv=[x for x in cases if x['version']==v]
 for tag,rows in [('all',allv),('default',[x for x in allv if x['script']=='defaults']),('after_renewal',[x for x in allv if x['script']=='renewals']),('hold',[x for x in allv if x['mode']in ['control','write_keep']]),('close',[x for x in allv if x['close_ms']!='']),('usual',[x for x in allv if x['close_ms']==''and x['script']not in ('qwire','offsetlong')]),('qwire',[x for x in allv if x['script']=='qwire']),('qoffset',[x for x in allv if x['script']=='offsetlong']),('policy',[x for x in allv if x['script']in('qwire','offsetlong')])]+[(j,[x for x in allv if x['mode']==j])for j in ['policy_0','policy_6','policy_24','policy_48','control','write_keep','write_close','write_query_close']]:
  for role in ['both','core','manager']:
   q=[x for x in rows if role=='both' or x['role']==role]
   sumset('r'+v+'.'+tag+'.'+role,q)
 if final:
  assert Counter(x['script']for x in allv)==dict(defaults=40,cross=48,renewals=36,qwire=24,offsetlong=24)
  assert Counter(x['role']for x in allv)==dict(core=86,manager=86)
  assert all(x['nice']==0 for x in allv)
  assert len(allv)==172
for x in totals:
 if x['group'].endswith('.both'):
  print(x['group'],x['n'],x['median'],x['p95'],x['maximum'],x['late'],x['gap'],x['afterlate'],x['aftergap'],x['worst'])
for k,v in [('summary',totals),('runner',runners),('runner-cpu',runnercpu),('issues',issues),('joint',joint),('watcher-cost',cost)]:wr(k,v)
if final:
 assert not outstanding and len(wires)==1376 and len(joint)==96 and len(power)==8
 for a in runs:
  if a['result']!='executed':assert any((b['type']=='offsetlong'if a['type']=='qoffset'else b['type']==a['type']and b['label'].startswith(a['label'][:-1]))and b['label'][-1]==a['label'][-1]and b['result']=='executed'for b in runs)
