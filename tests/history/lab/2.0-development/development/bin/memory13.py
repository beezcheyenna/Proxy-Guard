if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')
def completed_long(group):
 if group!='endurance':
  yield from campaign(group)
  return
 # The full, separately scheduled six-firmware cohort. Keep the earlier cohort in the raw ledger.
 original={m['fw']:(r,d,m)for r,d,m in campaign('endurance',False)}
 repeats=[*campaign('steadyAgain'),*campaign('steadyMore')]
 if not os.getenv('INTERIM'):
  assert len(repeats)==len(original)==6
  assert {v['fw'] for _,_,v in repeats}==set(original)=={'ow24','ow25','im24','im25','is24','is25'}
 for r,d,m in repeats:
  if m['fw'] not in original and os.getenv('INTERIM'):continue
  earlier,_,base=original[m['fw']]
  assert earlier['start_utc']<r['start_utc'] and earlier['run']!=r['run']
  for k in ['fw','mode','test','combo','server','transport','duration_seconds','tester_sha256','base']:
   assert base[k]==m[k],(k,base.get(k),m.get(k))
  assert m['tester_sha256']==sha(w/'opt/proto/endurance11.py')
  yield r,d,m

from statistics import median
import collections
base=w/'artifacts/v10'
def process_stats(sample,name):
 processes=sample['mem']
 child=[v for v in processes.values() if v['role']=='supervisor'and v['depth'] and v['Name']==name and processes.get(str(v['PPid']),{}).get('Name')=='sh']
 assert len(child)==1,[(v['Name'],v['depth'],v['PPid'],v['pid']) for v in processes.values()]
 return child[0]
def check(path,driver,build,step,length,role,trace):
 d=path/'evidence/steady'
 m=read(path/'manifest.json')
 assert m['tester_sha256']==sha(w/'opt/proto'/driver) and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'] and not m.get('capture_error') and not m.get('export_error')
 points=read(d/'samples.json')
 assert read(d/'complete.json')['ok'] and len(points)==length//step
 pp=[process_stats(sample,role)for sample in points]
 assert all(len(x['wire'])==4 and all(x['wire'].values())for x in points)
 assert len({v['pid']for v in pp})==1
 n=(300 if length==7200 else 120)//step
 proof=dict(build=build,firmware=m['fw'],interval_s=step,duration_s=length,role=role,run=path.name,samples=len(points),pid=pp[0]['pid'],fd_min=min(v['fd_count']for v in pp),fd_max=max(v['fd_count']for v in pp),sample_sha256=sha(d/'samples.json'))
 for k in ('VmRSS','RssAnon','RssFile','VmData'):
  series=[v[k]for v in pp]
  a,b=map(median,[series[:n],series[-n:]])
  proof.update({k+'_start_kib':a,k+'_end_kib':b,k+'_change_kib':b-a,k+'_lowest_kib':min(series),k+'_highest_kib':max(series)})
 print(build,m['fw'],step,length,proof['RssAnon_start_kib'],proof['RssAnon_end_kib'],proof['RssAnon_change_kib'])
 trace.extend(dict(build=build,firmware=m['fw'],period_s=step,duration_s=length,elapsed_s=round(sample['elapsed'],2),rss_kib=v['VmRSS'],anon_kib=v['RssAnon'],data_kib=v['VmData'],fd=v['fd_count'])for v,sample in zip(pp,points))
 return proof
summary=[];trace=[]
for path in [base,o]:
 for d in sorted(path.glob('retention/*')):
  m=read(d/'manifest.json')
  if not m.get('stopped'):continue
  summary.append(check(d,'retention1.py','before' if path==base else '2.0.0',m['period'],1800,'nft'if path==base else'proxy-guard-cor',trace))
if not os.getenv('INTERIM'):
 assert len(summary)==4 and len(trace)==1440
 for r,d,m in completed_long('endurance'):
  summary.append(check(d.parent,'endurance11.py','2.0.0',15,7200,'proxy-guard-cor',trace))
 assert len(summary)==10 and len(trace)==4320
 table('subscriber-retention',summary);table('subscriber-samples',trace)
