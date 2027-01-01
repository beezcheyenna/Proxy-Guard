if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter,defaultdict
import json,csv,os,hashlib,statistics as S,sys,math,itertools,re
root=P.cwd()
R=P(os.environ["R"])
V=P(os.environ['V'])
full='--final'in sys.argv
pkgs={'r7':'dd80f7835dc2ce4c542d8c7f9c57359350bf5955b4a43ffb36f403600c521ccf','r6':'ebb4a7b3fa6d6b7016d9fbe164999428bf0f6f80a45debfa4bfcde636c213cac'}
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def js(p):return json.loads(p.read_text())
def lines(f):return [json.loads(t)for t in f.read_text().splitlines()if t.strip()] if f.exists()else []
def table(n,it):
 p=P('report',n+'.tsv')
 if not it:return
 with p.open('w')as f:
  w=csv.DictWriter(f,fieldnames=it[0].keys(),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(it)
def ms(n):return round(n/1000000,6)
def pct(a,z=.95):return sorted(a)[math.ceil(z*len(a))-1]
def mid(a):return round(S.median(a),6)
def cat(lo,hi):
 return 'conflict' if hi<lo else 'within' if hi<=40 else 'over' if lo>40 else 'gap'
def inv(t,a,b):
 return min(t,max(a,b))>=min(a,b)
def obs(f,t):
 if not f.exists():return '',''
 xs=list(csv.DictReader(f.open(),delimiter='\t'))
 good=[x for x in xs if int(x['start'])>=t and int(x['pending'])&256 and int(x['flags'])&4==0 and x['state'] not in 'XZ-']
 if not good:return '',''
 return ms(int(good[0]['end'])-t),ms(int(good[-1]['start'])-t)
def checkcpu():
 states=lines(d/'overhead.jsonl')
 assert [a['label']for a in states]==['idle','loaded']
 sched=lines(d/'scheduler.jsonl')
 busy=lines(d/'cpuload.jsonl')
 assert len(busy)==1 and busy[0]['jobs']==6 and len(busy[0]['info'])==6
 for b,q in zip(states,sched,strict=True):
  assert q['process']==b['watcher']and b['label']==q['label']
  assert q['first']and q['last']and all(i[1:]==[0,0,0]for i in q['first']+q['last'])
  assert b['gate'] and b['samples']==b['stable']==401 and b['span_ns']>=39900000000
  records=js(d/('cpu-'+b['label']+'.json'))
  assert len(records)==401 and all(not x['holding']and x['trip']==records[0]['trip'] and min(x['watch']['managers'],x['watch']['cores'])>=1 for x in records)
  if b['label']=='loaded':
   assert q['busy']>95
   for line in busy[0]['info']:
    start,stop,used,done=line.split()
    assert done=='True' and float(used)>0 and float(start)<records[0]['t']*1e-9<records[-1]['t']*1e-9<float(stop)
  prop=100*b['cpu_ns']/b['span_ns']
  assert abs(prop-b['percent'])<1e-6
  cpus.append(dict(label=label,id=k,version=v,phase=b['label'],cpu=round(prop,6),busy=round(q['busy'],5),time_ns=b['cpu_ns'],span_ns=b['span_ns'],n=401,normal=True))
def measure(name,m,t):
 flows=m['paths'];assert set(flows)=={'tcp4','tcp6','udp4','udp6'}
 for a in flows.values():
  assert a['last']>=35 and a['holes']==0 and a['sent']-a['last']>12 and a['last_tx']<a['first_missing_tx']<a['end_tx'] and a['end_tx']>m['flush_ns']+130000000
 lo=max(a['last_tx']for a in flows.values())
 hi=max(a['first_missing_tx']for a in flows.values())
 done=max(a.get('first_missing_end',a['first_missing_tx']) for a in flows.values())
 return ms(lo-t),ms(hi-t),ms(done-t)
samples=[];cpus=[];inventory=[];wires=[];events=[];waiting=[];warnings=[];raws=set()
def verifyCase(p):
 global k,label,v,d
 c=js(p); fw=c['fw'];s=c['script'];v=c['variant'][-2:];k=p.parent.name[-8:];d=p.parent/fw/'evidence';label=c.get('label',k)
 if c['result']=='in-progress':
  waiting.append((label,k));assert not full;return
 assert fw=='ow24'and c['client']=='p2s' and c['scenario']=='tproxy-candidate'
 m=c[fw];a=m['command'];net=[a[i+1]for i,x in enumerate(a)if x=='-netdev']
 assert a[0]=='qemu-system-x86_64' and '-nodefaults'in a and 'accel=kvm'in a[a.index('-machine')+1] and a[a.index('-smp')+1]=='3'
 assert a.count('-nic')==1 and a[a.index('-nic')+1]=='none'
 assert len(net)==1 and net[0].startswith('stream,') and net[0].endswith('addr.type=unix,addr.path='+str(root/'vm/staging'/k/'link'))
 assert not (root/'vm/staging'/k).exists() and not (V/'machine'/k).exists()
 assert m['boot'] and m['exit']==0 and m['stopped']>m['started'] and not c.get('stop_error')
 assert all(P(x).is_file() and not P(x).stat().st_mode&0o222 for x in m['base_chain'])
 assert c['ipk']==pkgs[v] and c['kit']['luci-app-proxy-guard_2.1.0-'+v[-1]+'_x86_64.ipk']==c['ipk']
 ok=c['result']=='executed'; assert ok or c['result']=='incomplete'
 kit={x:y for x,y in c['kit'].items() if x.startswith('guest/')}
 spec={'duallock':'fwproof','dualload':'load5','diagload':'load5','diaglock':'fwproof','diagstress':'fwproof','netprobe':'matched','netfast':'matched'}.get(s,s)
 two=s.startswith('dual') or s.startswith('diag')
 for x,y in kit.items():
  rel=P(x).relative_to('guest')
  if s in ('netprobe','netfast') and str(rel)=='watch-time':assert y==sha(P('net/watch-net' if s=='netprobe'else 'net/watch-fast'))
  elif not two or str(rel)not in ['measure.py','bench']:
   assert y==sha(R/'vm'/spec/'client'/rel),(x,s,k)
 if ok:assert c['verified']
 res=dict(group=s,label=label,id=k,version=v,benchmark=kit['guest/bench'],guestkit=hashlib.sha256(json.dumps(kit,sort_keys=True).encode()).hexdigest(),isolated=True,clean=True,result=c['result'],ipk=c['ipk'],base=m['base_chain'][0].split('/')[-1],duration=round(m['stopped']-m['started'],1),error=str(c.get('error',''))[:120].replace('\n',' '))
 inventory.append(res)
 if not ok:warnings.append((label,k,res['error']));return
 assert "24.10.8" in (p.parent/fw/'base.txt').read_text() and "6.6.144"in (p.parent/fw/'base.txt').read_text()
 def read(name):return lines(d/(name+'.jsonl'))
 def by(name):return {x['trial']:x for x in read(name)}
 pre,aft,cpu,ctr,trc=map(by,['pretrial','after','cpu','counters','tracer'])
 if s=='matched':checkcpu()
 if two:
  workers=by('scheduling')
  assert len(workers)==len(pre)
  assert all(x['workers']and all(r[1:]==[0,0,0]for r in x['workers']) for x in workers.values())
  assert sha(P('vm',s,'client/bench'))==kit['guest/bench']
 assert pre.keys()==aft.keys()==ctr.keys()==trc.keys()
 assert len(pre)==len(list(d.glob('*-measure.json')))
 if not two:assert len(pre)==(8 if s=='fwproof' else 16 if s in ('netprobe','netfast') else 20)
 assert set(z.split('-')[-1]for z in pre)=={'manager','core'}
 for trial,u in sorted(pre.items()):
  path=d/(trial+'-measure.json');r=js(path);t=r['kill_ns'];pid=r['pid'];sig=r['signal_done_ns'];role=trial.split('-')[-1];manager=role=='manager'
  assert pid==u['pid'] and pid in u['bindings']
  assert trc[trial]['returncode']==0
  if manager:
   assert pid in u['managers'] and u['core'] in u['bindings'] and u['core']!=pid
   assert pre[trial.replace('manager','core')]['pid']==u['core']
  else:assert u['core']==pid
  assert t<sig and r['flush_ns']>=t
  x=aft[trial]
  assert x['rc']==0 and x['holding']and x['trip']>x['old']and x['last'][role] and 'br-lan' not in x['gate'] and 'service_ifaces' in x['gate']
  assert any(re.search(r'packets [1-9]',z) for z in ctr[trial]['lines'])
  lock=spec=='fwproof';jobs=0;remain=''
  if lock:
   def target(kind):return [z for z in read(kind)if z['target']==pid]
   times=target('contention')
   start,finish=[next(z['ns']for z in times if z['action']==op)for op in ('locked','unlocked')]
   assert start<t<r['flush_ns']<finish
   first,last=target('boundary');post=target('postunlock')[0]
   assert start<first['ns']<last['ns']<finish<post['ns']
   assert all('service_ifaces'in q['gate'] and 'br-lan'not in q['gate']for q in [first,last])
   assert first['holding']and first['trip']==x['trip']
   assert manager or post['holding']and 'br-lan'not in post['gate']
   remain=ms(finish-r['flush_ns'])
  if not lock or s=='diagstress':
   z=cpu[trial];jobs=z['jobs']
   assert jobs==(6 if spec=='matched' or s=='diagstress' or int(trial[:2])%2==0 else 3) and len(z['info'])==jobs
   for line in z['info']:
    st,ed,pc,ok=line.split()
    assert ok=='True' and float(pc)>0 and float(st)<t*1e-9<r['exit_ns']*1e-9<float(ed)
  f=d/(trial+'-timeline.tsv');xs=f.read_text().splitlines();h=xs[0].split();assert int(h[4])==pid and int(h[2])==u['watcher']
  orig=sha(path);assert orig not in raws;raws.add(orig)
  lo,hi,upper=measure(trial,r,t)
  pidfds=[r['exit_ns'],int(h[6])];delts=[r['flush_ns']]
  obs1,seen=obs(d/f'obs-{pid}.tsv',t)
  mark=r.get('mark_ns',0);alive=r.get('not_yet_ns',0)
  qlo=qhi=qend=jointlo=jointhi=jointend=conflict=other_digest=''
  if two:
   bfile=d/('second-%d.json'%pid);b=js(bfile);other_digest=sha(bfile)
   assert b['pid']==pid and b['kill_ns']==t and b['signal_done_ns']==sig
   assert r['sender_pid']!=b['sender_pid'] and (r['stream'],b['stream'])==(0,1)
   assert r['sched']==r['nice']==b['sched']==b['nice']==0
   qlo,qhi,qend=measure(trial,b,t)
   pidfds.append(b['exit_ns']);delts.append(b['flush_ns'])
   jointlo=max(lo,qlo);vals=[];bounds=[];conflict=0
   for rolepath,a1 in r['paths'].items():
    b1=b['paths'][rolepath]
    l=max(a1['last_tx'],b1['last_tx']);up=min(a1['first_missing_tx'],b1['first_missing_tx']);end=min(a1['first_missing_end'],b1['first_missing_end'])
    assert up<=end
    vals.append(up);bounds.append(end)
    if l>end:conflict+=1
    wires.append(dict(label=label,vm=k,trial=trial,path=rolepath,lo1=ms(a1['last_tx']-t),hi1=ms(a1['first_missing_tx']-t),end1=ms(a1['first_missing_end']-t),lo2=ms(b1['last_tx']-t),hi2=ms(b1['first_missing_tx']-t),end2=ms(b1['first_missing_end']-t),jointlo=ms(l-t),jointhi=ms(up-t),jointend=ms(end-t),conflict=int(l>end)))
   jointhi=ms(max(vals)-t);jointend=ms(max(bounds)-t)
   obs2,seen2=obs(d/f'other-{pid}.tsv',t)
   pending=min((a for a in [obs1,obs2]if a!=''),default='')
   alive=max(alive,b.get('not_yet_ns',0))
   events.append(dict(label=label,vm=k,trial=trial,role=role,lock=lock,jobs=jobs,wall=ms(sig-t),cpu=ms(r['cpu_cost']),bracket=ms(r['bracket_end']-r['bracket_start']),wait=ms(r['sched_wait']),switches=r['sched_switches'],vol=r['voluntary'],preempt=r['forced'],pending_a=obs1,pending_b=obs2,pending=pending,nft_a=ms(delts[0]-t),nft_b=ms(delts[1]-t),nft=ms(min(delts)-t),trace=workers[trial]['trace_signal']))
  ee=min(pidfds);dd=min(delts)
  assert ee>=t and dd>=t
  points=[l.split() for l in xs[2:]if l.strip()]
  worker=[q for q in points if int(q[2])!=u['watcher']and t-15000000<=int(q[0])<=max(dd,t+10000000)]
  buckets=defaultdict(list)
  for line in worker:buckets[line[2]].append(int(line[6]))
  wait=max([max(y)-min(y) for y in buckets.values()]or[0])
  samples.append(dict(label=label,id=k,version=v,script=s,trial=trial,role=role,lock=lock,jobs=jobs,signal=ms(sig-t),lo=lo,hi=hi,end=upper,span=round(hi-lo,6),status=cat(lo,hi),pidfd=ms(ee-t),delete=ms(dd-t),after=round(hi-ms(ee-t),6),fromret=round(hi-ms(sig-t),6),premark=bool(alive and alive>t+hi*1e6),pending=obs1,source=(x.get('lease')or{}).get('source',''),wait=ms(wait),lockleft=remain,lo2=qlo,hi2=qhi,end2=qend,jointlo=jointlo,jointhi=jointhi,jointend=jointend,conflicts=conflict,combined=('conflict' if conflict else cat(jointlo,jointend))if two else '',sha256=orig,other=other_digest))
for p in sorted((V/'raw').glob('*/runs/*/case.json')):
 verifyCase(p)
for n,y in [('inventory',inventory),('samples',samples),('scheduler',events),('cpu',cpus),('dual-paths',wires)]:table(n,y)
print('VMs',len(inventory),'in progress',waiting,'incomplete',warnings,'events',len(samples))
print('trials',Counter((x['script'],x['version'])for x in samples))
for v in ['r6','r7']:
 for role in ['manager','core']:
  a=[q['hi']for q in samples if q['role']==role and q['version']==v and q['script']=='matched']
  if a:print('matched',v,role,len(a),mid(a),pct(a),max(a))
for q in samples:
 if q['status']!='within' or q['combined'] not in ('','within') or q['signal']>4:
  print('check',q['label'],q['trial'],q['lo'],q['hi'],q['signal'],q['delete'],q['pidfd'],q['combined'],q['jointend'])
