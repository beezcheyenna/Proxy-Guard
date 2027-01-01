if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter,defaultdict
import csv,hashlib,json,sys,math,statistics,os
final='--final' in sys.argv
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def lines(d,name):
 p=d/(name+'.jsonl')
 return [json.loads(x)for x in p.read_text().splitlines()if x.strip()] if p.exists()else []
def table(name,data):
 if not data:return
 path=P('report')/(name+'.tsv')
 with path.open('w')as out:
  w=csv.DictWriter(out,delimiter='\t',lineterminator='\n',fieldnames=list(data[0]));w.writeheader();w.writerows(data)
def ms(n):return round(n*1e-6,6)
def files(group):return sorted(P(group,'runs').glob('*/case.json'))
def trs(xs):return {e.get('trial',e.get('kind')):e for e in xs if 'trial'in e or 'kind'in e}
expected={'2.1.0-r8':read(P('candidate/result.json'))['sha256'],'2.1.0-r7':'dd80f7835dc2ce4c542d8c7f9c57359350bf5955b4a43ffb36f403600c521ccf','2.1.0-r1':'d4a0ee4f706b9a168220cfdb132f87c22aa2b760ec84695a085299f589a20fb9'}
assert sha(next(P('candidate').glob('*.ipk')))==expected['2.1.0-r8']
trials=[];cpus=[];cases=[];skipped=[];links=[]
for group in ['comparison','focus','client','series','traced','blocktime','load','renew','synced','fwproof','follow','loadagain']:
 for path in files(group):
  rec=read(path);fw=rec['fw'];key=path.parent.name[-8:];ver=rec['variant']
  if rec['result']=='in-progress':
   assert not final;continue
  d=path.parent/fw/'evidence';script=rec['script'];client=rec['client'];g=rec[fw];args=g['command'];extra=group in ('focus','comparison','loadagain')
  info=dict(id=key,version=ver,group=group,script=script,firmware=fw,client=client,scenario=rec['scenario'],status=rec['result'])
  nets=[args[i+1]for i,z in enumerate(args)if z=='-netdev'];base=P.cwd()/'vm'/'staging'/key
  assert args[0]=='qemu-system-x86_64' and '-nodefaults' in args and args[args.index('-nic')+1]=='none' and 'accel=kvm' in args[args.index('-machine')+1]
  assert len(nets) in (1,2) and all(n.startswith('stream,') and ',addr.type=unix,addr.path='+str(base)+'/' in n for n in nets),nets
  assert g['boot'] and g['exit']==0 and g['stopped']>=g['started'] and not base.exists()
  assert all(P(p).is_file() and not P(p).stat().st_mode&0o222 for p in g['base_chain'])
  assert rec['ipk']==expected[ver],(info,rec['ipk'])
  success=rec['result']=='executed' and rec['verified']
  cases.append(dict(**info,ipk=rec['ipk'],vcpus=int(args[args.index('-smp')+1]),isolated=True,clean=True,error=rec.get('error','')[:200].replace('\n',' ')))
  if script=='life' and extra and success:
   assert rec['from']=='2.1.0-r7' and rec['tests'] and not any(rec['tests'].values())
  if script=='matched':
   assert rec['kit']['guest/bench']==sha(P('comparison/meter2'))
   assert ver=='2.1.0-r'+rec['cmp_rev']
  sched={s['label']:s for s in lines(d,'scheduler')}
  for x in lines(d,'overhead'):
   lbl=x['label'];entry=sched.get(lbl,{})
   tasks=entry.get('first',[])+entry.get('last',[])
   normal=bool(tasks) and all(item[1:]==[0,0,0]for item in tasks)
   if script=='matched' and success:assert normal
   cpus.append(dict(**info,phase=lbl,seconds=round(x['span_ns']/1e9,3),percent=round(x['percent'],5),guest_busy=round(entry['busy'],4) if entry else '',stable=x['stable'],samples=x['samples'],gate=x['gate'],default_sched=normal if tasks else '',watch=x['watch'],worker_percent=round(x['thread_observed_percent'],5)))
   if success:assert x['stable']==x['samples']==401 and x['gate']
  if script=='restore5':
   seq=lines(d,'link-test')
   for event in seq:links.append(dict(**info,action=event['action'],detail=json.dumps(event,separators=(',',':'))))
  after=trs(lines(d,'after'));cpu=trs(lines(d,'cpu'));pre=trs(lines(d,'pretrial'));ctr=trs(lines(d,'counters'))
  for f in sorted(d.glob('*-measure.json')):
   tag=f.name[:-len('-measure.json')]
   if 'link' in tag or 'tun' in tag:continue
   if script=='repeat5' and rec['scenario'].startswith('tun'):
    after={('%02d-'%idx)+v['kind']:v for idx,v in enumerate(lines(d,'after'))}
   a=after.get(tag,{});role=a.get('kind',tag.split('-')[-1]);m=read(f)
   if not a and not ((group=='client' or script=='repeat5') and rec['scenario'].split('-')[0] in ('update','reload')):
    skipped.append((key,tag,script,rec['result']));continue
   if 'kill_ns' not in m:continue
   zero=m['kill_ns'];rel=lambda n:ms(n-zero)if n else ''
   flow=m['paths'];assert set(flow)=={'tcp4','tcp6','udp4','udp6'}
   low=rel(max(q['last_tx']for q in flow.values()));high=rel(max(q['first_missing_tx']for q in flow.values()))
   assert low<high
   stat='within' if high<=40 else 'over' if low>40 else 'gap'
   trace=d/(tag+'-timeline.tsv')
   ready=m['exit_ns']
   if trace.is_file() and trace.stat().st_size:
    aux=int(trace.read_text().splitlines()[0].split()[6])
    if aux>zero:ready=min(ready,aux)
   pend=None;observed=None
   observations=d/('obs-%s.tsv'%m['pid'])
   if observations.exists():
    for r in csv.DictReader(observations.open(),delimiter='\t'):
     if int(r['start'])>=zero and int(r['pending'])&256 and not (int(r['flags'])&4) and r['state']not in 'XZ-':
      if not pend:pend=int(r['end'])
      observed=int(r['start'])
   jobs=cpu.get(tag,{}).get('jobs',0)
   if not a and role=='core':
    updates=lines(d,'update')
    if script=='repeat5':
     j=int(tag.split('-')[0])
     assert lines(d,'replacement')[j]['unchanged']
     updates=[x for x in updates if x['tag']=='baseline'][j:j+1]+[x for x in updates if x['tag']=='after'][j:j+1]
    assured=bool(success and updates[0]['gate'] and not updates[-1]['gate'] and updates[-1]['holding'] and updates[-1]['last']['core'] and updates[-1]['trip']>updates[0]['trip'])
   elif not a:
    check=lines(d,'fw4check')[-1]
    assured=bool(success and check['bench']==check['fw4']==0 and check['trip1']>check['trip0'] and any(x['holding'] and (x['last']or{}).get('manager')for x in lines(d,'during_reload')))
   else:assured=a['rc']==0 and a['holding'] and a['trip']>a['old'] and 'br-lan'not in a['gate'] and 'service_ifaces'in a['gate']
   if success and (extra or ver=='2.1.0-r8'):assert assured,(info,tag)
   if jobs and success:
    assert len(cpu[tag]['info'])==jobs
    for item in cpu[tag]['info']:
     start,finish,used,done=item.split()
     assert done=='True' and float(used)>0 and float(start)<zero/1e9<m['exit_ns']/1e9<float(finish),(key,tag,item)
   if extra and success:
    assert assured and (a['last'][role] if a else updates[-1]['last'][role]),(info,tag)
    if pre:assert pre[tag]['pid']==m['pid'] and m['pid']in pre[tag]['bindings']
    if script=='matched':
     assert len(cpu[tag]['info'])==jobs and all('True'in item for item in cpu[tag]['info'])
     assert m['observer']=='normal' and tag in ctr
     assert all(q['sent']-q['last']>12 and q['end_tx']>m['flush_ns']+130000000 for q in flow.values())
   row=dict(**info,trial=tag,role=role,jobs=jobs,signal_done=rel(m.get('signal_done_ns')),last_pass=low,cutoff=high,gap=round(high-low,6),category=stat,pidfd=rel(ready),pidfd_lower=rel(m.get('last_live_ns')),post_pidfd=round(high-rel(ready),6),delete_seen=rel(m.get('flush_ns')),pending=rel(pend),pending_still=rel(observed),exit_flag=rel(m.get('mark_ns')),no_flag=rel(m.get('not_yet_ns')),before_flag=bool(m.get('not_yet_ns') and high<rel(m['not_yet_ns'])),lease=(a.get('lease')or{}).get('source',''),confirmed=assured,holes=sum(p['holes']for p in flow.values()),sha256=sha(f))
   trials.append(row)
def stats(label,xs):
 a=sorted(e['cutoff']for e in xs)
 return dict(group=label,n=len(a),median=round(statistics.median(a),5),p95=a[math.ceil(len(a)*.95)-1],maximum=a[-1],within=sum(x['category']=='within'for x in xs),over=sum(x['category']=='over'for x in xs),unclear=sum(x['category']=='gap'for x in xs),max_last=max(x['last_pass']for x in xs),max_after=max(x['post_pidfd']for x in xs),early=sum(x['post_pidfd']<0 for x in xs),before_flag=sum(x['before_flag']for x in xs),pending_seen=sum(x['pending']!=''for x in xs),holes=sum(x['holes']for x in xs))
sets=defaultdict(list)
for r in trials:
 ver=r['version'][-2:];scope=r['group'] if r['group']in ('focus','comparison','follow','loadagain') else 'main'
 if not r['confirmed']:continue
 if r['status']!='executed':scope='partial'
 sets[ver+'-'+scope].append(r)
 if scope=='partial':continue
 sets[ver+'-all'].append(r)
 sets[ver+'-all-'+r['role']].append(r)
 if r['jobs']>=3:
  sets[ver+'-load'+str(r['jobs'])+'-'+r['role']].append(r)
  sets[ver+'-load-any-'+r['role']].append(r)
 if scope=='comparison':
  sets[ver+'-comparison-'+str(r['jobs'])+'-'+r['client']+'-'+r['role']].append(r)
  sets[ver+'-comparison-'+str(r['jobs'])+'-'+r['role']].append(r)
assert len({r['sha256']for r in trials})==len(trials)
s=[stats(k,v)for k,v in sorted(sets.items())]
table('capture-all',trials);table('timing-groups',s);table('cpu',cpus);table('guests',cases);table('over40-and-gaps',[t for t in trials if t['category']!='within']);table('tun',links)
print('Guests',Counter(c['status']for c in cases),'trials',len(trials),'skipped',skipped)
for x in s:
 if x['group'].endswith(('-all','-comparison-6-core','-load-any-core')):print(x['group'],x['n'],x['median'],x['p95'],x['maximum'],'over/gaps',x['over'],x['unclear'])
for x in cpus:print(x['id'],x['client'],x['version'],x['phase'],x['percent'],x['guest_busy'],x['stable'])
