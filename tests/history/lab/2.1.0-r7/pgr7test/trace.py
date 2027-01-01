if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,os,json,csv
label,name=sys.argv[1:3]
q=next(r for r in csv.DictReader(open('report/samples.tsv'),delimiter='\t')if r['label']==label and r['trial']==name)
print([(k,v)for k,v in q.items()if v and k not in ('sha256','other')])
d=next((P(os.environ['V'])/'raw').glob('*/runs/*'+q['id']+'/ow24/evidence'))
m=json.loads((d/(name+'-measure.json')).read_text());t=m['kill_ns'];rel=lambda n:round((int(n)-t)/1e6,4)
print('signal',t,m['pid'],[(k,rel(v))for k,v in m.items()if k.endswith('_ns')and v and k!='maxgap_ns'])
for k,p in m['paths'].items():print(k,rel(p['last_tx']),rel(p['last_rx']),rel(p['first_missing_tx']),rel(p['end_tx']))
lines=(d/(name+'-timeline.tsv')).read_text().splitlines()
print(lines[0],rel(lines[0].split()[6]))
seen={}
for ln in lines[2:]:
 a,b,tid,state,cpu,oncpu,wait,times,call,*other=ln.split()
 if not (-33<rel(a)<118):continue
 key=(state,cpu,times,call)
 if seen.get(tid)!=key:
  print(rel(a),rel(b),tid,state,cpu,round(int(oncpu)/1e6,3),round(int(wait)/1e6,3),times,call,*other)
  seen[tid]=key
print('target')
old=None
for z in csv.DictReader(open(d/('obs-%d.tsv'%m['pid'])),delimiter='\t'):
 a=dict(z);ts=[a[i]for i in ('state','flags','processor','pending','wchan')]
 if ts!=old and -8<rel(a['start'])<110:
  print(rel(a['start']),rel(a['end']),*ts,round(int(a['cpu'])/1e6,3),round(int(a['wait'])/1e6,3))
  old=ts
for line in map(json.loads,(d/'cpu.jsonl').read_text().splitlines()):
 if line['trial']==name:
  print('load',[(round(float(x.split()[0])*1000-t/1e6),round(float(x.split()[1])*1000-t/1e6),x.split()[2])for x in line['info']])
print(next(z for z in map(json.loads,(d/'after.jsonl').read_text().splitlines())if z['trial']==name))
