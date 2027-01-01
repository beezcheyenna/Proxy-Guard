if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,os,json,statistics,math,csv,hashlib,re
from collections import Counter,defaultdict
base=P('proof')
def load(name):return list(csv.DictReader((base/(name+'.tsv')).open(),delimiter='\t'))
def digest(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def lines(f):
 for line in f.open():yield json.loads(line)
def span(l):return ' / '.join(f'{s:.3f}' for s in (statistics.median(l),sorted(l)[math.ceil(.95*len(l))-1],max(l)))
def timecols(rows,name):return [float(r[name]) for r in rows if r.get(name)]
guests=load('guests');data=load('retest');old=load('original')
assert len(old)==5 and len(set(x['hash'] for x in old))==5
assert not any(int(v['holes'])for v in data)
assert all(float(v['last_pass'])<float(v['cutoff'])and float(v['signal_end'])>0 and float(v['pidfd'])>0 for v in data)
assert all(x['rc']=='0' and x['boot']=='True' and x['unix_only']=='True'for x in guests)
started=[v for v in lines(P('vm/logs/vm.jsonl'))if v['event']=='boot']
stopped=[v for v in lines(P('vm/logs/vm.jsonl'))if v['event']=='exited']
if '--final' in sys.argv:
 assert {v['pid']for v in started}=={v['pid']for v in stopped}
 assert all(v['rc']==0 for v in stopped)
 assert len(started)==len(stopped)==len(guests)
 assert not list(P('vm/staging').glob('????????'))
 assert not list((P(os.environ['RAM'])/'machine').iterdir())
 for c in guests:
  d=next(P('vm/runs').glob('*'+c['vm']+'/'+c['fw']+'/evidence'))
  if c['result']=='incomplete':
   assert c['script'].startswith('observe') and all(not f.stat().st_size for f in d.glob('*-measure.json')) and 'Function not implemented' in (d/'measure.log').read_text()
  else:
   assert c['result']=='executed' and 'PASS forwarding and exit' in (d/'measure.log').read_text()
   assert sum(r['vm']==c['vm'] for r in data)==len(list(d.glob('*-measure.json')))
print('kvm started/exited/cap',len(started),len(stopped),max(v['count']for v in started))
print('vm',Counter(v['result']for v in guests),'events',Counter((v['code'],v['probe'])for v in data))
for title,vals in [('stock',[v for v in data if v['code']=='stock']),('control',[v for v in data if v['code']=='profile']),('signal',[v for v in data if v['code']=='quick']),('normal-nice',[v for v in data if v['code']=='qbase']),('nice-minus-5',[v for v in data if v['code']=='paired'])]:
 if not vals:continue
 print(title,len(vals),Counter(v['result']for v in vals),'max gap',max(timecols(vals,'gap')),'min lock headroom',min((float(v['external_unlock'])-float(v['cutoff']) for v in vals if v['external_unlock']),default=None))
 if title=='stock': continue
 print('step events',Counter(v['events']for v in vals),'ACK',Counter(v['step_ok']for v in vals),'sends',Counter(v['step_nsend']for v in vals))
 for p in ['filled','original']:
  pts=[r for r in vals if r['probe']==p and r['case'].startswith('load')]
  if not pts:continue
  print(title,p,'high-load',len(pts),'cutoff',span(timecols(pts,'cutoff')),'ack',span(timecols(pts,'step_ack')),'completion',span(timecols(pts,'step_done')))
  for kind in ['core','manager']:
   subgroup=[x for x in pts if x['case']=='load-'+kind]
   if not subgroup:continue
   print(kind,len(subgroup),'used',sum(timecols(subgroup,'step_urgent')),'cutoff',span(timecols(subgroup,'cutoff')),'ack',span(timecols(subgroup,'step_ack')),'trigger',span(timecols(subgroup,'step_trigger')))
   for vm in sorted(set(x['vm'] for x in subgroup)):
    line=[x for x in subgroup if x['vm']==vm]
    print(vm,kind,'closed',span(timecols(line,'cutoff')),'ack',span(timecols(line,'step_ack')))
print('sample records above threshold')
for r in data:
 if r['result']!='within':
  print(*[r[k] or '-' for k in 'vm code probe trial pending exit_flag pidfd step_trigger step_send0 step_ack step_done last_pass cutoff result'.split()])

