if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import csv,json,hashlib,sys,statistics
def js(p):return json.loads(p.read_text())
def filehash(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def inside(c):return {k:v for k,v in c['kit'].items() if k.startswith('guest/')}
def obs(n):return [json.loads(x) for x in (d/(n+'.jsonl')).read_text().splitlines() if x.strip()]
orig=next(p for p in P('fwproof/runs').glob('*/case.json') if js(p)['client']=='p2s' and js(p)['variant']=='2.1.0-r8' and js(p)['result']=='executed')
ref=js(orig)
assert ref["verified"] and ref["variant"]=='2.1.0-r8'
rows=list(csv.DictReader(open('report/capture-all.tsv'),delimiter='\t'))
items=[]
for path in [orig,*sorted(P('follow/runs').glob('*/case.json'))]:
 c=js(path);v=c['variant'];key=path.parent.name[-8:];d=path.parent/c['fw']/'evidence'
 if c['result']!='executed':continue
 a=c[c['fw']]['command'];b=ref[ref['fw']]['command']
 assert c['verified'] and c['client']==ref['client']=='p2s' and c['scenario']==ref['scenario']=='tproxy-candidate'
 assert c['fw']==ref['fw']=='ow24' and a[a.index('-smp')+1]==b[b.index('-smp')+1]
 assert inside(c)==inside(ref)
 for k,p in inside(c).items():assert p==filehash(P("vm")/c['script']/'client'/P(k).relative_to('guest'))
 trials=[z for z in rows if z['id']==key]
 assert len(trials)==8 and Counter(z['role']for z in trials)=={'manager':4,'core':4}
 for z in trials:
  tag=z['trial'];p=d/(tag+'-measure.json');m=js(p);w=m['pid'];k=m['kill_ns'];end=m['signal_done_ns'];f=m['flush_ns']
  assert filehash(p)==z['sha256'] and z['confirmed']=='True' and z['holes']=='0' and z['version']==v
  events=[q for q in obs('contention')if q['target']==w]
  lock=next(q['ns'] for q in events if q['action']=='locked')
  unlock=next(q['ns'] for q in events if q['action']=='unlocked')
  assert lock<k<end<unlock and k<f<unlock
  first,last=[q for q in obs('boundary') if q['target']==w]
  aft=next(q for q in obs('postunlock') if q['target']==w)
  old=next(q for q in obs('after') if q['trial']==tag)
  assert lock<first['ns']<last['ns']<unlock<aft['ns']
  assert first['holding'] and first['trip']==old['trip']>old['old']
  assert any(q['holding'] and q['trip']>old['old'] and q['dead'][z['role']]for q in events if q['action']=='wait')
  assert all('br-lan' not in q['gate'] and 'service_ifaces' in q['gate'] for q in [first,last])
  assert z['role']=='manager' or (aft['holding'] and 'br-lan'not in aft['gate'])
  assert all(x['first_missing_tx']<unlock and x['sent']-x['last']>12 and x['end_tx']>f+130000000 for x in m['paths'].values())
  items.append(dict(stage='original' if path==orig else 'repeat',version=v,vm=key,trial=tag,role=z['role'],signal_return=z['signal_done'],lower=z['last_pass'],upper=z['cutoff'],after_signal=round(float(z['cutoff'])-float(z['signal_done']),6),delete_seen=z['delete_seen'],exit_seen=z['pidfd'],unlock=round((unlock-k)/1e6,6),held_and_closed=True,category=z['category'],sha256=z['sha256']))
for k in ['original','repeat']:
 for v in ['2.1.0-r7','2.1.0-r8']:
  if k=='original'and v.endswith('r7'):continue
  a=[x for x in items if x['stage']==k and x['version']==v]
  if '--final'in sys.argv:assert len(a)==8,(k,v,len(a))
  if a:print(k,v,len(a),max(float(x['upper'])for x in a),max(float(x['after_signal'])for x in a))
with open('report/locked-repeat.tsv','w')as h:
 w=csv.DictWriter(h,fieldnames=items[0].keys(),delimiter='\t',lineterminator='\n')
 w.writeheader();w.writerows(items)

src=next(p for p in P('focus/runs').glob('*/case.json') if js(p)['client']=='p2s' and js(p)['script']=='load5' and js(p)['variant']=='2.1.0-r8' and js(p)['result']=='executed')
base=js(src)
load=[]
for path in [src,*sorted(P('loadagain/runs').glob('*/case.json'))]:
 c=js(path);k=path.parent.name[-8:];d=path.parent/c['fw']/'evidence'
 if c['result']!='executed':continue
 assert c['verified'] and c['variant']==base['variant']=='2.1.0-r8' and c['fw']==base['fw']=='ow24'
 assert c['client']==base['client']=='p2s' and c['scenario']==base['scenario']=='tproxy-candidate'
 assert c['kit']==base['kit'] and c['ipk']==base['ipk']
 assert c['ow24']['command'][c['ow24']['command'].index('-smp')+1]==base['ow24']['command'][base['ow24']['command'].index('-smp')+1]
 a=[z for z in rows if z['id']==k];assert len(a)==20 and Counter(z['role']for z in a)=={'manager':10,'core':10}
 for z in a:
  assert z['jobs']==('6' if int(z['trial'][:2])%2==0 else '3') and z['confirmed']=='True' and z['holes']=='0'
  p=d/(z['trial']+'-measure.json')
  assert filehash(p)==z['sha256']
  m=js(p);assert all(x['sent']-x['last']>12 and x['end_tx']>m['flush_ns']+130000000 for x in m['paths'].values())
  load.append(z)
 print(k,'load6/3',len(a),max(float(x['cutoff'])for x in a),Counter(x['category']for x in a))
if '--final'in sys.argv:assert len(load)==40
with open('report/loaded-repeat.tsv','w')as h:
 w=csv.DictWriter(h,fieldnames=load[0].keys(),delimiter='\t',lineterminator='\n')
 w.writeheader();w.writerows(load)
