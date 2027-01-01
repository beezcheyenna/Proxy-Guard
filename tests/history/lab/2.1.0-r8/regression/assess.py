if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter,defaultdict
import csv,json,os,sys,statistics,math,hashlib
def js(p):return json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def table(n,d):
 if not d:return
 with open('report/'+n+'.tsv','w')as f:
  w=csv.DictWriter(f,fieldnames=d[0],delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(d)
def inp(n):return list(csv.DictReader(open('report/'+n+'.tsv'),delimiter='\t'))
def lines(p):return [json.loads(x)for x in p.read_text().splitlines()if x.strip()]
def perc(a):return sorted(a)[math.ceil(.95*len(a))-1]
pkg=js(P('candidate/result.json'));r5='dd80f7835dc2ce4c542d8c7f9c57359350bf5955b4a43ffb36f403600c521ccf'
root=P(os.environ['W'])/'raw'
final='--final' in sys.argv
cases=[];bad=[];vms=[];allc={};tun=[];udp=[];state=[]
for f in sorted(root.rglob('case.json')):
 if f.parent.parent.name!='runs': continue
 key=f.parent.name[-8:];section=str(f.parent.parent.parent.relative_to(root))
 c=js(f);fw=c['fw'];ok=c['result']=='executed'
 if c['result']=='in-progress':
  assert not final;continue
 assert ok or c['result']=='incomplete'
 assert c.get('verified') if ok else True
 assert key not in allc
 allc[key]=(section,c)
 r=dict(id=key,section=section,fw=fw,client=c['client'],scenario=c['scenario'],version=c['variant'],script=c['script'],result=c['result'])
 if not ok:bad.append(key)
 d=f.parent/fw/'evidence'
 if section in ('focus','diagnostics','comparison'):
  assert c['ipk']==(r5 if c['variant']=='2.1.0-r7' else pkg['sha256'])
  if c.get('kit'):
   for n in ['init.sh','measure.py','bench']:
    assert c['kit']['guest/'+n]==sha(P('vm')/c['script']/'client'/n)
 if ok and c.get('tests'):assert not any(c['tests'].values())
 if ok and section=='diagnostics':
  log=(d/'loopback.log').read_text().splitlines()
  for a in [x.split()for x in log if x.startswith('OBSERVE')]:
   assert (a[3]=='true')==(a[1]=='lost') and float(a[4])<1250
   udp.append(dict(guest=key,name=a[1],code=a[2],timed_out=a[3],milliseconds=a[4],attempts=a[5],associations=a[6]))
  assert len(udp)==96 and all(x==12 for x in Counter(a['name']for a in udp).values())
 if ok and c['script']=='statediag':
  for j in lines(d/'lateread.jsonl'):
   a=j['sequence'];m=js(d/(j['trial']+'-measure.json'))
   t=lambda n:round((n-m['kill_ns'])/1e6,5)
   until=t(max(q['first_missing_tx']for q in m['paths'].values()))
   found=[z for z in a if z['holding'] and z['trip']>j['before']]
   assert found
   state.append(dict(vm=key,trial=j['trial'],stop=until,initial_read=t(a[0]['ns']),first_observed=t(found[0]['ns']),stale_readings=len(a)-len(found),samples=len(a)))
 if ok and c['script']=='restore5':
  a,b,e=lines(d/'link-test.jsonl');z=js(d/'link-timings.json')
  assert a['action']=='foreign' and a['gate'] and a['before']==a['after']
  assert b['active'] and not b['gate'] and b['holding'] and b['event'] and b['cause']['source']=='tunnel'
  assert e['same'] and not e['holding'] and e['state']=='allowing'
  assert z['exit_ns']==0 and b['pid']==z['pid'] and set(z['paths'])=={'tcp4','tcp6','udp4','udp6'}
  assert all(q['end_tx']>z['flush_ns']+130000000 and q['sent']-q['last']>12 for q in z['paths'].values())
  tun.append(dict(vm=key,version=c['variant'],same_pid=e['same'],no_false_alarm=True,reason=b['cause']['source'],cutoff=round((max(q['first_missing_tx']for q in z['paths'].values())-z['down_ns'])/1e6,6),missing=e['missing'],recovery=e['elapsed']))
 cases.append(r)
 for m in [fw]+(['browser'] if section=='ui/vm'else []):
  v=c[m];a=v['command'];net=[a[i+1]for i,k in enumerate(a)if k=='-netdev']
  base=P.cwd()/('ui/vm' if section=='ui/vm' else 'vm')/'staging'/key
  assert v['boot'] and v['exit']==0 and v['stopped']>v['started']
  assert a[0]=='qemu-system-x86_64' and '-nodefaults'in a and 'accel=kvm'in a[a.index('-machine')+1]
  assert a.count('-nic')==1 and a[a.index('-nic')+1]=='none' and len(net)in (1,2)
  assert all(x.startswith('stream,')and ',addr.type=unix,addr.path='+str(base)+'/' in x for x in net)
  assert not base.exists() and all(P(x).is_file() and not P(x).stat().st_mode&0o222 for x in v['base_chain'])
  vms.append(dict(**r,machine=m,isolated=True,clean_stop=True,base=P(v['base_chain'][0]).name,seconds=round(v['stopped']-v['started'],3)))
repeat=[]
for k in bad:
 g,c=allc[k]
 q=[v for v,(h,b) in allc.items()if h==g and b['result']=='executed' and all(b.get(n)==c.get(n)for n in ('ipk','variant','fw','scenario','client','script','kit')) and b['started']>=c['finished']]
 if final:assert q,(k,c.get('error'))
 repeat.append(dict(first=k,section=g,retest=','.join(q),error=str(c.get('error','')).replace('\n',' ')[:256]))
table('lab-inventory',vms);table('retries',repeat);table('interface',tun);table('udp-observed',udp);table('state-lag',state)
print('VMs',len(vms),'cases',len(cases),'retries',[(x['first'],x['retest'])for x in repeat]);print('TUN',tun)
if final:
 assert len(tun)==2 and len(udp)==96 and len(state)==12
 assert sum(x['section']=='comparison' and x['result']=='executed'for x in cases)==8
 assert sum(x['section']=='focus'and x['result']=='executed'for x in cases)==18
 assert sum(x['section']=='ui/vm'and x['result']=='executed'for x in cases)==2
assert not any('setpriority('in f.read_text() or 'sched_setscheduler('in f.read_text() for f in [P('comparison/meter2.c'),*P('src/package/src').glob('*.c'),*P('src/package/src').glob('*.h')])
cpu=defaultdict(list);results=[]
for a in inp('cpu'):
 if a['status']!='executed' or a['script']!='matched':continue
 assert a['default_sched']=='True' and a['samples']==a['stable']=='401' and a['gate']=='True'
 if a['phase']=='loaded':assert float(a['guest_busy'])>95
 cpu[(a['version'],a['client'],a['phase'])].append(a)
for k,aa in sorted(cpu.items()):
 if final:assert len(aa)==2
 results.append(dict(version=k[0],client=k[1],phase=k[2],seconds=round(sum(float(x['seconds']) for x in aa),3),busy=round(statistics.mean(float(x['guest_busy'])for x in aa),3),cpu=round(statistics.mean(float(x['percent'])for x in aa),4),samples=sum(int(x['samples'])for x in aa),runs=','.join(x['id'] for x in aa)))
table('cpu-summary',results)
if final:assert len(cpu)==8
