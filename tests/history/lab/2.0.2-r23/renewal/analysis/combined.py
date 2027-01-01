if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,statistics,hashlib,math
from collections import Counter,defaultdict
root=P.cwd()
def read(p):return json.loads(p.read_text())
def tab(p):
 with p.open()as f:return list(csv.DictReader(f,delimiter='\t'))
def save(p,rows):
 with p.open('w')as f:
  w=csv.DictWriter(f,fieldnames=rows[0],delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def stat(source):
 a=[float(v['block_ms'])for v in source];ks=[float(v['signal_ms'])for v in source]
 return dict(n=len(a),median=round(statistics.median(a),4),p95=round(sorted(a)[math.ceil(.95*len(a))-1],4),max=round(max(a),4),signal_max=round(max(ks),4),over40=sum(y>=40 for y in a))
new=[x for x in tab(root/'windows.tsv') if x['mode']!='prior']
members={};rows=[];skips=0
for v in new:
 p=root.parent/v['file'];d=p.parent
 c=read(d/'run.json');x=read(p)
 key=d.name,p.name
 assert key not in members
 members[key]=p
 rows.append(dict(source=v['group'],client=v['client'],fw=c['fw'],program='sslocal' if c['fw']=='is24'else 'sing-box',role=v['role'],trial=v['trial'],jobs=v['jobs'],block_ms=v['stop_ms'],signal_ms=v['kill_to_stop'],upper_ms=v['upper_ms'],last_pass_ms=v['last_sent_pass_ms'],gap_ms=v['gap_ms'],holes=sum(w['holes'] for w in x['paths'].values()),file=str(p.relative_to(root))))
for v in tab(root/'checks/timings.tsv'):
 p=root/v['file'];d=p.parent
 key=d.name,p.name
 if key in members:
  assert sha(p)==sha(members[key]) and v['case'] in ('ss','tproxy')
  skips+=1;continue
 members[key]=p
 x=read(p);paths=x['paths'].values()
 t=max(a['first_missing_tx']for a in paths);last=max(a['last_tx']for a in paths)
 rows.append(dict(source=v['case'],client=v['client'],fw=v['fw'],program=v['program'],role=v['role'],trial=p.name[:-13],jobs=0,block_ms=v['block_ms'],signal_ms=v['signal_to_block_ms'],upper_ms=(t-x['last_live_ns'])/1e6,last_pass_ms=(last-x['exit_ns'])/1e6,gap_ms=(t-last)/1e6,holes=v['holes'],file=str(p.relative_to(root))))
assert skips==4 and len(rows)==len(members)==174
save(root/'combined.tsv',rows)
summary=[]
for name,cond in [('all',lambda r:True),('manager',lambda r:r['role']=='manager'),('core',lambda r:r['role']=='core'),('nonload',lambda r:int(r['jobs'])==0),('cpu_load',lambda r:int(r['jobs'])!=0),('timed_renewal',lambda r:r['source']=='synced')]:
 vs=[r for r in rows if cond(r)];summary.append(dict(group=name,**stat(vs)));print(summary[-1])
for name in sorted({r['client'] for r in rows}):
 vs=[r for r in rows if r['client']==name];summary.append(dict(group=name,**stat(vs)))
save(root/'groups.tsv',summary)
print('prior holes',sum(int(r['holes'])for r in rows),'unique',len(rows))
for r in sorted(rows,key=lambda r:-float(r['block_ms']))[:7]:
 print(r['client'],r['role'],r['source'],r['trial'],'jobs',r['jobs'],'last',r['last_pass_ms'],'stop',r['block_ms'],'width',r['gap_ms'])
