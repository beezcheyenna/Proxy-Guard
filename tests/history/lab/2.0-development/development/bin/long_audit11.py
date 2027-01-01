if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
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
 for r,e,m in campaign(group,False):
  if r['job']=='endurance/004':
   assert r['passed']=='False' and m['fw']=='is24' and read(e/'steady/complete.json')['ok'] is False
   continue
  assert r['passed']=='True',r['job']
  yield r,e,m
 for r,e,m in campaign('steadyRetry'):
  assert r['firmware']=='is24'
  yield r,e,m


import statistics,math
def p95(items):return round(sorted(items)[math.ceil(len(items)*.95)-1],3)
def median(items):return round(statistics.median(items),2)
def parse(r,d,m,long):
 d=d/'steady'
 length=7200 if long else 1200
 if long:
  assert m['duration_seconds']==length and m['tester_sha256']==sha(w/'opt/proto/endurance11.py')
 assert m['server']=='sing-box' and m['combo']=='pwx' and m['mode']=='public'
 code=read(d/'complete.json')
 assert code['ok'] and code['original_configuration_restored'] and code['duration_seconds']==length
 assert not code.get('cleanup_error') and len(code['checks'])>=14
 data=read(d/'samples.json')
 if long:assert [json.loads(b) for b in (d/'observations.jsonl').read_bytes().splitlines()]==data
 assert len(data)==code['samples']>=length//15 and data[-1]['elapsed']>=length-17
 ages=[x['elapsed']for x in data]
 assert ages[0]<5 and all(0<t-s<25 for s,t in zip(ages,ages[1:]))
 labels={'tcp4','udp4','tcp6','udp6'}
 assert all(set(x['wire'])==labels and set(x['wire_detail'])==labels for x in data)
 roles=['daemon','supervisor','fast_watch','heartbeat_watch']
 ranges={}
 for role in roles:
  samples=[i['processes'][role]for i in data]
  assert len({(x['pid'],x['started'])for x in samples})==1
  fs=[x['fds']for x in samples]
  assert max(fs)-min(fs)<=32
  ranges[role+'_fd_min']=min(fs);ranges[role+'_fd_max']=max(fs)
 rss=[];lat=[];ann=[];heartbeat_ok=0;late=[];non_live=[]
 for pos,x in enumerate(data):
  st=x['status'];time_elapsed=x['elapsed'];supervision=x['supervision']
  assert supervision['restart_count']==0
  if st.get('enforcement')!='allowing':
   non_live.append(pos)
   assert st['enforcement']=='unverified' and x['live_checks'][-1]['enforcement']=='allowing'
  hb=st.get('heartbeat')or{}
  if hb.get('last_ok') is True and hb.get('allowed'):heartbeat_ok+=1
  a=supervision.get('resources',{})
  value=a.get('rss_kib')
  if value:rss.append(value)
  points={}
  for channel in sorted(labels):
   v=x['wire_detail'][channel]
   assert x['wire'][channel] and v['ok'] and v['sent']<=v['finished']
   assert v['source'][0]==('10.77.0.2'if channel.endswith('4')else'fd77:88::2')
   t=round((v['finished']-v['started'])*1000,3);lat.append(t)
   if t>750:late.append(pos)
   points[channel+'_ms']=t
  ann.append(dict(job=r['job'],elapsed_s=round(time_elapsed,3),enforcement=st.get('enforcement'),verified=True,steady_wire_pass=4,rss_sum_KiB=value,log_bytes=sum(x['logs'].values()),**points))
 assert len(rss)>=len(data)*.8
 tail=median(rss[-20:]);start=median(rss[:20])
 row=dict(job=r['job'],firmware=m['fw'],hours=round(length/3600,2),duration_s=length,samples=len(data),requests=len(lat),timeouts=0,process_changes=0,config_preserved=True,restored=True,heartbeat_up_samples=heartbeat_ok,display_live_rechecks=len(non_live),p95_ms=p95(lat),maximum_ms=max(lat),over_750ms=len(late),available_rss_samples=len(rss),first_5min_rss_kib=start,final_5min_rss_kib=tail,interval_rss_delta=round(tail-start,2),peak_rss_kib=max(rss),max_log_bytes=max(u['log_bytes']for u in ann),result_sha256=sha(d/'complete.json'),samples_sha256=sha(d/'samples.json'),**ranges)
 return row,ann
rows=[];details=[]
for group in ('longPair','endurance'):
 for r,d,m in completed_long(group):
  row,points=parse(r,d,m,group=='endurance')
  print(row['job'],row['firmware'],row['samples'],row['p95_ms'],row['maximum_ms'],row['interval_rss_delta'])
  rows.append(row);details.extend(points)
if not os.environ.get('INTERIM'):
 assert len(rows)==8 and {r['firmware'] for r in rows if r['duration_s']==7200}==set('ow24 ow25 im24 im25 is24 is25'.split())
 table('endurance',rows);table('endurance-window',details)
