if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,json,os,hashlib,itertools,collections,statistics as st
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';assert w==P.cwd() and w in o.parents
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write(n,rows):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rows[0]));doc.writeheader();doc.writerows(rows)
refs=list(csv.DictReader((dest/'pooled-cpu-runs.csv').open(encoding='utf-8-sig')))
assert len(refs)==18 and len(set((r['profile'],r['firmware'])for r in refs))==6
measure=[];summary=[]
states=['stopped','disabled','web','public','lite']
for run in refs:
 d=o/run['batch']/run['profile']/'quiet'/run['run'];assert w in d.parents
 a,b=[float(t.split()[0])for t in (d/'settled.txt').read_text().splitlines() if t and t.split()[0].replace('.','').isdigit()]
 assert b-a>=74.8
 file=d/'evidence/resident.jsonl'
 rows=[json.loads(z)for z in file.read_text().splitlines()]
 assert len(rows)==10 and set(r['stage']for r in rows)=={s+str(i)for s in states for i in range(2)}
 for z in rows:
  state=z['stage'][:-1];fields=z['fields']
  assert set(fields)==({'setup'} if state=='stopped' else {'daemon','supervisor','fast_watch','heartbeat_watch','setup'})
  proc=list(fields.values())
  assert all(m.get('source') and (m.get('Rss')or m.get('VmRSS'))for m in proc),(z,run)
  group=','.join(sorted({m['source']for m in proc}))
  rss=sum(m.get('Rss',m.get('VmRSS'))for m in proc)
  anon=sum(m['RssAnon']for m in proc)if all('RssAnon'in m for m in proc)else None
  backed=sum(m['RssFile']for m in proc)if all('RssFile'in m for m in proc)else None
  pss=sum(m['Pss']for m in proc) if all('Pss'in m for m in proc)else None
  priv=sum(m['Private_Dirty']+m['Private_Clean']for m in proc)if all('Private_Dirty'in m and 'Private_Clean'in m for m in proc) else None
  assert not pss or 0<pss<=rss
  measure.append(dict(batch=run['batch'],profile=run['profile'],firmware=run['firmware'],vCPU=2,state=state,window=int(z['stage'][-1])+1,source=group,sum_rss_KiB=rss,sum_anon_rss_KiB=anon,sum_file_rss_KiB=backed,pss_KiB=pss,private_KiB=priv,settled_s=round(b-a,2),run=run['run'],data_sha256=sha(file)))
for fw,state in itertools.product(['ow24','ow25','both'],states):
 item=dict(firmware=fw,state=state)
 for profile,heading in [('ref1','repaired_1x'),('v7','previous_2'),(o.name,'version_2')]:
  rows=[m for m in measure if m['profile']==profile and m['state']==state and fw in ('both',m['firmware'])]
  assert len(rows)==3*(4 if fw=='both' else 2)
  for key in ['sum_rss_KiB','sum_anon_rss_KiB','sum_file_rss_KiB','pss_KiB','private_KiB']:
   data=[m[key]for m in rows]
   item[heading+'_'+key]=round(st.mean(data),2) if None not in data else None
 summary.append(item)
write('pooled-memory-windows',measure);write('pooled-memory',summary)
print('memory samples',len(measure),collections.Counter(m['source']for m in measure))
for r in summary:
 if r['firmware']=='both':print(*r.values())
