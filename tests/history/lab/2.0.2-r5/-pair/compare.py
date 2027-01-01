if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from collections import Counter
from pathlib import Path as P
import csv,hashlib,json,sys,math,re
from score import analyze,write,export,summary
def compare(stage):
 scores=[]
 for lane in 'AB':
  name=stage+'-'+lane;d=P('runs')/name
  c=json.loads((d/'case.json').read_text())
  assert c['lane']==lane and c['round']==stage and c['result']=='executed'
  q=c['is24'];args=q['command']
  assert args[args.index('-nic')+1]=='none' and args.count('-netdev')==1 and 'addr.type=unix' in args[args.index('-netdev')+1] and 'accel=kvm' in ' '.join(args)
  assert q['boot'] and q['exit']==0
  kit={k:v for k,v in c['kit'].items() if k.startswith('guest/')}
  assert all(hashlib.sha256((P('capture' if stage.startswith('p1') else 'capture2')/k).read_bytes()).hexdigest()==v for k,v in kit.items())
  checksum={p.split('/')[-1]:h for h,p in (x.split() for x in (P('inventory')/(stage+'-ipk.sha256')).read_text().splitlines())}
  assert c['kit'][c['pkg']]==checksum[c['pkg']] and c['profile']==('2.0.0-4' if lane=='B' and stage.startswith('p2') else '2.0.0-5')
  assert c['fixed']==(lane=='A' and stage.startswith('p1'))
  score=analyze(name);scores.append((c,score))
  print('trace',name,score['collect']['trace'],'pcap',score['collect']['pcap'])
 c1,s1=scores[0];c2,s2=scores[1]
 y1=s1['settings'];y2=s2['settings']
 cfgdiff={k:[y1.get(k),y2.get(k)]for k in sorted(set(y1)|set(y2))if y1.get(k)!=y2.get(k)}
 host=[json.loads(r) for r in (P('host')/(stage+'.jsonl')).open()]
 seen=sorted(set(p for x in host for p in x['qemu']))
 pids=sorted([c1['is24']['pid'],c2['is24']['pid']])
 assert seen==pids
 lag=abs(s1['start_wall']-s2['start_wall'])
 launchlag=abs(c1['qualified_released']-c2['qualified_released'])
 def visits(lane):return [json.loads(r)['host']for r in (P('runs')/(stage+'-'+lane)/'is24/evidence/visits.jsonl').open()]
 a,b=visits('A'),visits('B')
 overview={'stage':stage,'vms':pids,'qemu_max':max(len(r['qemu']) for r in host),'versions':[s1['version'],s2['version']],'same_base':c1['is24']['base_chain']==c2['is24']['base_chain'],'same_media':c1['is24']['mounts'][1:]==c2['is24']['mounts'][1:],'config_diff':cfgdiff,'same_uci':s1['uci_sha256']==s2['uci_sha256'],'same_domain_order':a==b,'domains_A_B':[len(a),len(b)],'host_signal_skew_s':round(launchlag,4),'guest_wall_skew_s':round(lag,4),'host_complete':all(x['qemu']==pids for x in host if max(c['qualified_released']for c,s in scores)+1<x['wall']<min(c['qualified_released']+s['duration']for c,s in scores)-1)}
 write(stage+'-paired.json',overview);print('Pair',overview)
 return [s['traffic']for c,s in scores]
alltraffic=[]
if __name__=='__main__':
 for arg in sys.argv[1:]:
  for lines in compare(arg):alltraffic.extend(lines)
 export('traffic.csv',alltraffic)
