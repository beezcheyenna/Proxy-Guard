if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,hashlib,sys,os,collections,statistics,re
final='--final' in sys.argv
base=P('proof');base.mkdir(exist_ok=True)
data=[]; guests=[]
def put(path,rows):
 if not rows:return
 with open(path,'w')as f:
  t=csv.DictWriter(f,fieldnames=rows[0],delimiter='\t',lineterminator='\n');t.writeheader();t.writerows(rows)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def delay(x):return round(x/1e6,6)
ipk=sha(next(P('candidate').glob('*.ipk')))
assert ipk=="6bc51a3e78aee04ed232134576f52bbbe9403d77144081c7a1d1b8b700637c06"
bench_hash='5c7bf533b663611d25f1c2be7412e8836d70df3254bc65d1c7946644a3063587'
for f in sorted([*P('client/runs').glob('*/case.json'),*P('load/runs').glob('*/case.json')]):
 c=json.loads(f.read_text());case=f.parent.name;key=case[-8:];k=c['script'];cli=c['client'];fw=c['fw'];scene=c['scenario'].split('-')[0]
 if c['result']!='executed':
  print('waiting',case,c['result'])
  if final:raise ValueError(case)
  continue
 g=c[fw]
 assert g['boot'] and g['exit']==0 and g['stopped']>=g['started'] and c['verified']
 assert c['ipk']==ipk and c['variant']=='2.1.0-r4'
 assert c['kit']['guest/bench']==bench_hash and c['kit']['guest/exit-sample']==sha(P('vm')/k/'client/exit-sample')
 cmd=g['command']
 assert cmd[cmd.index('-nic')+1]=='none' and '-nodefaults' in cmd
 net=[cmd[i+1] for i,v in enumerate(cmd)if v=='-netdev']
 assert len(net)==1 and net[0].startswith('stream,') and 'addr.type=unix' in net[0]
 assert not P(net[0].split('addr.path=')[1]).parent.exists()
 assert all(P(path).is_file() and P(path).stat().st_mode&0o222==0 for path in g['base_chain'])
 d=f.parent/fw/'evidence'
 for output in ['measure.log','watch.jsonl']:assert (d/output).is_file()
 def records(name):return [json.loads(l)for l in (d/(name+'.jsonl')).read_text().splitlines()]if(d/(name+'.jsonl')).exists()else[]
 files=sorted(d.glob('*-measure.json'));assert files
 for trialfile in files:
  trial=trialfile.name[:-len('-measure.json')];m=json.loads(trialfile.read_text());pid=m['pid'];t=m['kill_ns']
  ms=lambda n:delay(int(n)-t)
  pf=m['exit_ns'];x=d/(trial+'-timeline.tsv')
  if x.exists():
   hdr=x.read_text().splitlines()[0].split()
   assert int(hdr[4])==pid and int(hdr[6])>0
   pf=min(pf,int(hdr[6]))
  pids=[o for o in records('watch')if pid in o['bindings']]
  assert pids,(key,trial,pid)
  lead=next((r['core']['start']for r in pids if r['core']['pid']==pid),None)
  a=(d/(trial+'-exit.txt')).read_text().splitlines()
  hdr=a[0].split();pilot=hdr[0]=="PILOT"
  assert int(hdr[1])==pid
  r=list(csv.DictReader(a[1:],delimiter=' '))
  assert len(r)==int(hdr[10] if pilot else hdr[6])
  observed=int(hdr[8] if pilot else hdr[4]);assert observed>t
  t0=int(hdr[4]if pilot else hdr[2])
  use=int(hdr[9]if pilot else hdr[5])
  flag=down=removed=0
  if pilot:
   assert int(hdr[2])==lead
   flag,down,removed=map(int,hdr[5:8])
   assert not flag or flag>=t
  else:
   flag=next((int(o['end'])for o in r if int(o['tid'])==pid and int(o['flags'])&4 and int(o['end'])>=t),0)
  rows=[o for o in r if int(o['begin'])>=t]
  assert not any(int(o['flags'])&4 and int(o['end'])<t for o in r if int(o['tid'])==pid)
  term=[o for o in rows if int(o['flags'])&4]
  z=next((ms(o['end'])for o in term if o['state']=='Z' and int(o['tid'])==pid),'')
  ctr=collections.Counter(o['wchan']for o in term if o['state']=='D')
  stk=(d/(trial+'-stack.txt')).read_text()
  tunwait='[tun]'in stk and 'do_exit' in stk and ('rcu_barrier' in stk or 'synchronize_rcu' in stk)
  if k in ('linkcheck','notun'):
   iface=next(a for a in records('interfaces')if a['label']==trial)
   assert iface['target']==pid and (bool(iface['links'])==('nikki'in iface['names'])==(k=='linkcheck'))
  cpu=next((a['jobs']for a in records('cpu')if a['trial']==trial),0)
  paths=m['paths'];assert set(paths)=={'tcp4','tcp6','udp4','udp6'}
  end=max(a['first_missing_tx']for a in paths.values());last=max(a['last_tx']for a in paths.values())
  assert all(a['end_tx']>m['flush_ns']+130000000 and a['sent']-a['last']>12 for a in paths.values())
  desc=('update-control' if k=='paired' else 'pilot-tun'if k=='linkcheck'else 'pilot-update'if k=='testpilot'else 'no-tun' if k=='notun'else 'unchanged'if k=='singplain'else 'load-'+cli if k=='load'else scene)
  data.append(dict(guest=key,fw=fw,group=desc,client=cli,trial=trial,pid=pid,load=cpu,send_done=ms(m['signal_done_ns']),unready=ms(m['last_live_ns']),pidfd=ms(pf),independent_pidfd=ms(observed),first_exiting=ms(flag) if flag else '',leader_zombie=z,tun_down=ms(down)if down else '',tun_deleted=ms(removed)if removed else '',first_missing=ms(end),after_pidfd=delay(end-pf),notify_after_pidfd=delay(m['flush_ns']-pf),last_ok=ms(last),probe_interval=delay(end-last),holes=sum(a['holes']for a in paths.values()),stack_tun_rcu=tunwait,waiting_samples=str(ctr.most_common(3)),post_signal_samples=len(rows),other_thread_exiting=sum(int(o['tid'])!=pid for o in term),observer_cpu_ms=delay(use),observer_span_ms=delay(observed-t0),sample_count=len(r),earlier_than_pidfd=delay(min(observed,pf)-flag) if flag else '',measure_sha=sha(trialfile)))
 guests.append(dict(id=key,case=case,fw=fw,script=k,count=len(files),ipk=ipk,isolated=True,shutdown=True,cleanup=True))
put(base/'guest.tsv',guests);put(base/'exit.tsv',data)
for key in sorted(set(q['group']for q in data)):
 rows=[q for q in data if q['group']==key]
 def rng(name):
  v=[round(q[name],3)for q in rows if q[name]!=''];return (len(v),min(v),max(v))if v else '-'
 print(key,len(rows),'sig-pidfd',rng('pidfd'),'stop',rng('after_pidfd'),'flag',rng('first_exiting'),'tun',sum(a['stack_tun_rcu'] for a in rows),'del',rng('tun_deleted'),'down',rng('tun_down'))
if final:
 assert len(guests)==10 and len(data)==49 and len({q['measure_sha']for q in data})==49
 assert not any(P('vm/staging').glob('*/link'))and not any(f.is_dir()for f in P('vm/staging').iterdir())
 assert not list((P(P('logs/work').read_text().strip())/'machine').iterdir())
 print('verified',len(data),'cases',len(guests),'guests')

