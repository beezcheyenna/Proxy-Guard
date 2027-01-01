if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,re,csv
from collections import Counter
def get(f):return json.loads(f.read_text())
def rows(name):
 f=d/(name+'.jsonl')
 return list(map(json.loads,f.read_text().splitlines()))if f.is_file()else []
def export(file,data):
 if not data:return
 with P('report',file).open('w')as f:
  writer=csv.DictWriter(f,fieldnames=data[0],delimiter='\t',lineterminator='\n')
  writer.writeheader();writer.writerows(data)
names=dict(pwxr='PassWall',pwsr='PassWall',p2x='PassWall2',p2s='PassWall2',hpr='HomeProxy',ocr='OpenClash',nkr='Nikki')
details=[];tot=Counter();tt=Counter();seen=set();normal=0;gaps=[];suites=[]
for g in ['vm','client','series','traced','blocktime','load','renew','synced','contention']:
 for p in sorted(P('fwproof' if g=='contention' else g,'runs').glob('*/case.json')):
  c=get(p)
  if c['result']=='in-progress':continue
  if g!='vm' and c['result']=='incomplete':
   if '--final' in sys.argv:
    others=[get(f) for f in p.parent.parent.glob('*/case.json') if f!=p]
    assert any(a['result']=='executed' and a.get('verified') and all(a.get(k)==c.get(k)for k in ['fw','scenario','ipk','client','script','variant','kit'])for a in others),p
   print('retained incomplete',p)
   continue
  label=p.parent.name;fw=c['fw'];d=p.parent/fw/'evidence'
  if g=='vm':
   suites.append(dict(id=label[-8:],firmware=fw,scenario=c['scenario'],tests=' '.join(c['tests']),failed=' '.join(k for k,v in c['tests'].items() if v),result=c['result']))
   continue
  assert c['result']=='executed' and c['verified'],label
  trial=c['scenario'].split('-')[0]
  client=c['client']
  files=list(d.glob('*-measure.json'));size=len(files);ctrl=c['variant']=='2.1.0-r1'
  key=fw+'-'+client+'-'+trial
  if g=='client':assert key not in seen;seen.add(key)
  targets=rows('watch');after=rows('after');ctr=rows('counters');pre=rows('pretrial')
  assert targets,p
  pg=('r1-'+g) if ctrl else g
  tot[pg]+=1;tt[pg]+=size
  if g!='client':
   assert len(pre)==len(after)==size and size==({'series':24,'traced':24,'blocktime':24,'contention':8}.get(g,12))
  if trial=='update':
   u=rows('update')
   assert rows('replacement')[0]['unchanged'] and u[0]['gate'] and u[0]['core'] in u[0]['pids']
   assert not u[-1]['gate'] and u[-1]['holding']
   if size:assert size==1 and u[-1]['last']['core'] and u[-1]['trip']>u[0]['trip']
   else:assert client.startswith('p2')
  elif trial in ['restart','modes']:
   if trial=='restart':
    restarted=rows('restart');assert len(restarted)==2 and all(v['ran']==0 and v['dropped'] and v['ready'] for v in restarted)
   a=rows('steady')[-1]
   if a['stable']<a['samples'] or a['samples']<80:gaps.append((label[-8:],a))
  elif trial=='reload':
   r=rows('fw4check')[-1];ep=get(d/'manager-measure.json')
   assert r['bench']==r['fw4']==0 and r['same'] and r['times'][1]>r['begin'] and r['trip1']>r['trip0']
   assert any(ep['pid'] in w['bindings'] and ep['pid'] in w['managers'] for w in targets)
   assert any(z['holding'] and (z['last'] or {}).get('manager') for z in rows('during_reload'))
  elif trial!='observe':
   assert len(after)==size and size>0,(label,len(after),size)
   for i,a in enumerate(after):
    k=a['kind'];tag=a.get('trial',k);m=get(d/(tag+'-measure.json'))
    assert a['rc']==0 and a['holding'] and a['trip']>a['old'] and 'br-lan' not in a['gate'] and 'service_ifaces' in a['gate']
    match=[w for w in targets if w['info']['error']==0 and m['pid'] in w['bindings'] and ((k=='manager' and (m['pid'] in w['managers'] or (trial=='jail' and m['pid']==w['core']['ppid'] and w['info']['managers']==1)))or(k=='core' and m['pid']==w['core']['pid']))]
    if k in ['core','manager']:assert match and a['last'][k],(label,tag,k)
    if g!='client' or ctr:
     assert ctr[i]['trial']==tag and any(re.search(r'packets [1-9]\d* .*drop.*proxy-guard:services',s)for s in ctr[i]['lines']),label
     normal+=1
    if pre:assert pre[i]['trial']==tag and pre[i]['pid']==m['pid']
    if g=='load':
     cpu=rows('cpu')[i]
     assert cpu['trial']==tag and len(cpu['info'])==cpu['jobs']
     for load in cpu['info']:
      start,end,used,done=load.split()
      assert done=='True' and float(used)>0 and float(start)<m['kill_ns']/1e9<m['exit_ns']/1e9<float(end)
    if trial=='lock' or g=='contention':
     assert m['flush_ns']<next(v['ns']for v in rows('contention')if v['action']=='unlocked'and v['target']==m['pid'])
  for f in files:
   m=get(f)
   assert m['kill_ns']<=m['signal_done_ns']<=m['exit_ns'] and m['kill_ns']<=m['last_live_ns']<=m['exit_ns'] and m['flush_ns']>0,f
   assert set(m['paths'])=={'tcp4','tcp6','udp4','udp6'}
   assert all(a['sent']-a['last']>12 and a['last']>=35 and a['end_tx']>m['flush_ns']+130000000 and a['end_tx']>a['first_missing_tx']>a['last_tx'] for a in m['paths'].values()),f
  details.append(dict(id=label[-8:],firmware=fw,version=c['variant'],group=g,client=names[client],core=P(targets[0]['core']['exe']).name,case=trial,key=key,measurements=size,replies=len(ctr)))
export('client-cases.tsv',details);export('firmware-cases.tsv',suites)
print('scenarios',dict(tot),'events',dict(tt),'drop counters',normal,'unstable',gaps)
if '--final'in sys.argv:
 assert tot==Counter(client=25,traced=3,blocktime=1,series=2,load=2,renew=2,synced=4,contention=2,**{"r1-synced":4,"r1-contention":2})
 assert tt==Counter(client=30,traced=72,blocktime=24,series=48,load=24,renew=24,synced=48,contention=16,**{"r1-synced":48,"r1-contention":16})
 assert {x.split()[2] for x in P('logs/jobs.log').read_text().splitlines()if len(x.split())==5 and x.split()[1]=='end' and x.split()[3]=='0' and x.split()[2]in seen}==seen
 assert not gaps
