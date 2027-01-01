if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,csv,hashlib,json,statistics as stats,math,collections,sys
final='--final' in sys.argv
out=P('evidence');out.mkdir(exist_ok=True)
r=P(os.environ['R'])
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def rd(f):return json.loads(f.read_text())
def jsonl(d,n):
 f=d/(n+'.jsonl')
 return list(map(json.loads,f.read_text().splitlines())) if f.is_file() else []
def idx(d,n):return {x['trial']:x for x in jsonl(d,n)}
def table(name,l):
 if not l:return
 with (out/(name+'.tsv')).open('w') as f:
  w=csv.DictWriter(f,list(l[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(l)
def ms(n):return round(n/1e6,6)
def code(why,flag):
 if why==256:return 'pidfd'
 if why==4:return 'TUN'
 return ('initial_or_unreadable','exiting','pending_kill')[flag]
def view(arm):
 f=P(arm);ipk=next(f.glob('*.ipk'));digest=sha(ipk);assert digest==(f/'SHA256SUMS').read_text().split()[0]
 h=rd(f/'files.json')['luci-app-proxy-guard']['files']
 return digest,h
arms={i:view(i) for i in ['candidate','probe','timer','timerb']}
assert arms['candidate'][0]=='ebb4a7b3fa6d6b7016d9fbe164999428bf0f6f80a45debfa4bfcde636c213cac'
for arm in ['probe','timer','timerb']:
 a,b=arms['candidate'][1],arms[arm][1]
 assert a.keys()==b.keys() and [i for i in a if a[i]!=b[i]]==['usr/lib/ucode/proxy_guard_observe.so']
inv=[];tr=[];cpu=[];act=[];failure=[];ongoing=[]
nc=dict(matched=6,renewcheck=6,rtrace=8,mtrace=10,detail=7,actual=6)
for f in sorted(P('.').glob('*/runs/*/case.json')):
 c=rd(f);tag=c['tag'];variant=c['arm'];name=c['script'];good=c['result']=='executed';fw=c['fw'];d=f.parent/fw/'evidence';obj=c[fw];key=f.parent.name[-8:]
 if c['result']=='in-progress':
  ongoing.append(tag);continue
 if not good:failure.append((tag,c.get('error')))
 cmd=obj['command']
 assert cmd[cmd.index('-smp')+1]=='3' and 'accel=kvm' in cmd[cmd.index('-machine')+1] and cmd[cmd.index('-nic')+1]=='none' and '-nodefaults' in cmd
 nets=[cmd[i+1] for i,v in enumerate(cmd) if v=='-netdev']
 assert len(nets)==1 and nets[0].startswith('stream,') and ',addr.type=unix,addr.path='+str(P.cwd()/'vm/staging'/key/'link') in nets[0]
 assert obj['boot'] and obj['exit']==0 and not (P('vm/staging')/key).exists() and not (P(os.environ['B'])/'machine'/key).exists()
 assert all(not P(p).stat().st_mode&0o222 for p in obj['base_chain'])
 assert c['ipk']==arms[variant][0]
 assert all(h==sha(P('vm')/name/'client'/k[6:])for k,h in c['kit'].items()if k.startswith('guest/'))
 for fn in ['fast-watch.uc','fast-state.uc','proxy_guard_observe.so']:
  checksum=next(h for path,h in arms[variant][1].items() if path.endswith('/'+fn))
  assert checksum in (d.parent/(fn+'.txt')).read_text()
 assert ('/usr/lib/ucode/proxy_guard_observe.so') in (d.parent/'proxy_guard_observe.so.txt').read_text()
 inv.append(dict(tag=tag,id=key,arm=variant,test=name,fw=fw,client=c['client'],result=c['result'],ipk=c['ipk'],bench=c['kit']['guest/bench'],meter=c['kit']['guest/watch-time'],isolated=True,closed=True,error=c.get('error','')[:160]))
 if not good:continue
 assert c['verified'] and (P('logs')/(tag+'.rc')).read_text()=='0'
 timed=variant in ('timer','timerb')
 assert timed==(name in ('actual','mtrace','rtrace','detail'))
 worker=[]
 for line in (d/'worker.tsv').read_text().splitlines() if timed and (d/'worker.tsv').exists() else []:
  values=list(map(int,line.split()))
  assert len(values)==13
  worker.append(dict(zip('tid reason flag begin previous scan seen acquired ready start finish cputime done'.split(),values)))
 pre=idx(d,'pretrial');post=idx(d,'after');jobs=idx(d,'cpu');ctr=idx(d,'counters');receipt=idx(d,'mgr_revalidated')
 assert len(pre)==len(post)==nc[name]*(1 if timed else 2) and (not timed or len(receipt)==nc[name]),(tag,len(pre),len(post),len(receipt))
 if name=='matched':
  sched={v['label']:v for v in jsonl(d,'scheduler')}
  for v in jsonl(d,'overhead'):
   z=sched[v['label']];assert all(t[1:]==[0,0,0] for t in z['first']+z['last']) and z['first'] and z['last']
   assert v['samples']==v['stable']==401 and v['gate']
   cpu.append(dict(tag=tag,phase=v['label'],pct=round(v['percent'],5),busy=round(z['busy'],4),seconds=v['span_ns']/1e9,normal=True,samples=v['samples']))
 for trial,base in pre.items():
  a=post[trial];role=a['kind'];mfile=d/(trial+'-measure.json');m=rd(mfile);z=m['kill_ns']
  assert a['holding'] and a['trip']>a['old'] and a['rc']==0 and a['last'][role] and 'br-lan'not in a['gate'] and 'service_ifaces'in a['gate'] and trial in ctr
  assert base['pid']==m['pid'] and m['pid'] in base['bindings']
  if role=='manager':
   assert m['pid'] in base['managers'] and m['pid']!=base['core'] and base['core'] in base['bindings']
   if timed:assert receipt[trial]['core']==base['core']
   else:assert pre[trial.replace('manager','core')]['pid']==base['core']
  def rel(n):return ms(int(n)-z) if n else ''
  flow=m['paths'];assert set(flow)=={'tcp4','tcp6','udp4','udp6'}
  assert all(q['sent']-q['last']>12 and q['end_tx']>m['flush_ns']+130000000 and q['last']>=35 for q in flow.values()),(tag,trial)
  lo=rel(max(q['last_tx'] for q in flow.values()));hi=rel(max(q['first_missing_tx'] for q in flow.values()));assert lo<hi
  n=jobs.get(trial,{}).get('jobs',0)
  if fw=='is24':
   assert n==6 and m['observer']=='normal'
   for info in jobs[trial]['info']:
    start,finish,used,done=info.split()
    assert done=='True' and float(used)>0 and float(start)<z/1e9<m['exit_ns']/1e9<float(finish)
  renew=m.get('renew_ns')
  changes=d/(trial+'-updates.tsv')
  adds=[int(x.split()[0]) for x in changes.read_text().splitlines() if ' add 'in x and int(x.split()[0])<=z] if changes.exists() else []
  if name=='actual':assert 0<m['replace_ns']<=renew<=z and m['offset_ms']==88 and (z-renew)>=88000000
  lines=(d/(trial+'-timeline.tsv')).read_text().splitlines()
  probe=int(lines[0].split()[-1]);ready=min([v for v in (probe,m['exit_ns']) if v>z])
  pts=[];obs=d/('obs-%d.tsv'%m['pid'])
  if obs.exists():
   pts=[r for r in csv.DictReader(obs.open(),delimiter='\t') if int(r['start'])>=z and int(r['pending'])&256 and not(int(r['flags'])&4) and r['state']not in 'XZ-']
  times=[w for w in worker if z<=w['seen']<=z+1000000000]
  w=min(times,key=lambda s:s['seen'])if times else None
  item=dict(tag=tag,id=key,arm=variant,firmware=fw,method=name,role=role,trial=trial,load=n,delay=base['delay'],after_renew=ms(z-renew) if renew else (ms(z-max(adds)) if adds else ''),lower=lo,upper=hi,category='within' if hi<=40 else 'over' if lo>40 else 'gap',send_done=rel(m['signal_done_ns']),pidfd=rel(ready),pidfd_lower=rel(m['last_live_ns']),delete_seen=rel(m['flush_ns']),source=(a.get('lease') or {}).get('source',''),pending_at=rel(pts[0]['end']) if pts else '',pending_last=rel(pts[-1]['start']) if pts else '',not_exiting=rel(m.get('not_yet_ns')),reason=code(w['reason'],w['flag']) if w else '',nrecords=len(times),tid=w['tid'] if w else '',prev_scan=rel(w['previous']) if w else '',scan=rel(w['scan']) if w else '',detection=rel(w['seen']) if w else '',submit=rel(w['start']) if w else '',returned=rel(w['finish']) if w else '',worker_end=rel(w['done']) if w else '',mutex=ms(w['acquired']-w['seen']) if w else '',net_wall=ms(w['finish']-w['start']) if w else '',net_cpu=ms(w['cputime']) if w else '',holes=sum(q['holes'] for q in flow.values()),verified=True,sha=sha(mfile))
  tr.append(item)
  if w:
   assert w['seen']<=w['acquired']<=w['ready']<=w['start']<=w['finish']<=w['done']
   for line in lines[2:]:
    y=line.split()
    if len(y)<10 or int(y[2])!=w['tid'] or int(y[1])<z-10000000 or int(y[0])>z+120000000:continue
    if y[3]!='D' and not (int(y[1])-int(y[0])>2000000):continue
    act.append(dict(tag=tag,trial=trial,start=rel(y[0]),end=rel(y[1]),state=y[3],call=y[8],wait=y[9],state_at=rel(y[10])if len(y)>10 else '',call_before=rel(y[11])if len(y)>11 else '',call_at=rel(y[12])if len(y)>12 else '',loc_at=rel(y[13])if len(y)>13 else '',submit=rel(w['start']),returned=rel(w['finish']),upper=hi))
table('inventory',inv);table('times',tr);table('cpu',cpu);table('sampler',act)
print('unfinished',ongoing,'failed',failure)
print('VMs',len(inv),'trials',len(tr),'holes',sum(x['holes']for x in tr))
print('cpu',[(x['tag'],x['phase'],x['pct'],x['busy'])for x in cpu])
statsrows=[]
for role in ['manager','core']:
 for tag in sorted(set(x['tag']for x in tr)):
  xs=[x for x in tr if x['role']==role and x['tag']==tag]
  if not xs:continue
  vals=sorted(x['upper']for x in xs)
  reasons=collections.Counter(x['reason']for x in xs)
  s=dict(role=role,tag=tag,n=len(vals),p50=round(stats.median(vals),6),p95=vals[math.ceil(.95*len(vals))-1],maximum=max(vals),over=sum(x['lower']>40 for x in xs),unclear=sum(x['lower']<=40<x['upper']for x in xs),before_pidfd=sum(x['upper']<x['pidfd'] for x in xs),pending=reasons['pending_kill'],exiting=reasons['exiting'],pidfd=reasons['pidfd'],no_detail=reasons[''],incorrect=sum(1 for x in xs if x['holes']))
  print(role,tag,'n=',len(vals),'med,max,over,gap',round(s['p50'],3),round(s['maximum'],3),s['over'],s['unclear'],'early',s['before_pidfd'],'reasons',dict(reasons))
  statsrows.append(s)
table('by_group',statsrows)
for row in sorted([x for x in tr if x['role']=='manager' and x['detection']!=''],key=lambda x:-x['upper'])[:9]:
 print(row['tag'],row['trial'],row['reason'],*[str(round(row[k],3)) for k in ['lower','upper','pidfd','detection','submit','returned','net_wall','worker_end']])
if final:
 assert not ongoing
 for case in inv:
  if case['result']!='executed':continue
  peer='A' if case['tag'].endswith('B') else 'B'
  assert any(item['tag']==case['tag'][:-1]+peer and item['bench']==case['bench'] and item['meter']==case['meter']for item in inv)
 assert not list((P(os.environ['B'])/'machine').iterdir()) and not [p for p in P('vm/staging').iterdir() if p.is_dir()]
 assert not sum(x['holes'] for x in tr)
 print('PASS')

