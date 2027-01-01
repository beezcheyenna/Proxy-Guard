if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
import statistics as st,itertools,collections
assert (w/'bin/socketsAB12E.py').read_bytes().replace(b'sockets-settled',b'sockets-followup')==(w/'bin/socketsFollow14.py').read_bytes()
ordered=[];seen=set()
for batch,n in [('sockets-settled',2),('sockets-followup',8)]:
 ms=sorted((o/batch).glob('*/manifest.json'),key=lambda p:read(p)['start'])
 if os.getenv('FIRST') and batch=='sockets-followup':continue
 assert len(ms)==n
 log=w/'logs'/('during-'+('ports'if n==2 else 'portsFollow')+'-v14.jsonl')
 frames=[json.loads(a)for a in log.read_bytes().splitlines()]
 names=[c[1]for g in frames for c in g['q']]
 assert not frames[0]['q'] and not frames[-1]['q'] and max(len(q['q'])for q in frames)==1
 assert list(dict.fromkeys(names))==[m.parent.name for m in ms]
 for m in ms:ordered.append(m)
stats=[]
orders=set(itertools.permutations(['oldscan','nextscan','scoped']))
for index,f in enumerate(ordered):
 m=read(f);fw=m['fw'];n=1+index//2
 assert fw==(('ow24','ow25')if n%2 else('ow25','ow24'))[index%2]
 assert m['ok'] and m['stopped'] and m['status']==0 and m['powered_off'] and m['validation_rc']==0 and m['kvm']['enabled']
 assert m['id']not in seen and m['id']==f.parent.name
 seen.add(m['id'])
 d=f.parent/'evidence';v=(d/'validation.log').read_text()
 for key in ['compare.py','compare.uc','oldscan.so','nextscan.so','scoped.so']:assert key+': OK'in v
 report=d/'port-comparison.json'
 assert [r['stage']for r in read(report)]==['quiet','busy']
 for g in read(report):
  assert g['matched'] and g['owned']==4 and g['tcp_listeners']==2
  assert (g['active_tcp'],g['udp_ports'],g['iterations'])==((0,2,300) if g['stage']=='quiet' else (1536,1024,56))
  assert len(g['paired'])==6 and {tuple(p)for p in g['paired']}==orders
  for pos,item in enumerate(g['paired']):
   a,b=item['oldscan'],item['nextscan']
   assert b['rows']==item['scoped']['rows']==4*g['iterations'] and a['rows']>=b['rows']
   for run in item.values():assert abs(run['user']+run['kernel']-run['cpu'])<.00001
   row=dict(round=n,firmware=fw,stage=g['stage'],run=m['id'],order=' '.join(item),iterations=g['iterations'],equal=True,base_rows=a['rows'],new_rows=b['rows'],base_cpu_s=a['cpu'],new_cpu_s=b['cpu'],base_user_s=a['user'],new_user_s=b['user'],base_system_s=a['kernel'],new_system_s=b['kernel'],delta_cpu_ms_per_scan=round((b['cpu']-a['cpu'])*1000/g['iterations'],5),delta_user_ms_per_scan=round((b['user']-a['user'])*1000/g['iterations'],5),manifest_sha256=sha(f),report_sha256=sha(report))
   stats.append(row)
print('records',len(stats),'guests',len(seen))
if os.getenv('FIRST'):exit()
assert len(stats)==120 and len(seen)==10
table('socket-paired-runs',stats)
summary=[]
for fw,stage in itertools.product(('ow24','ow25'),('quiet','busy')):
 parts=[v for v in stats if v['firmware']==fw and v['stage']==stage]
 assert len(parts)==30 and set(v['round']for v in parts)==set(range(1,6)) and set(collections.Counter(v['order']for v in parts).values())=={5}
 count=sum(x['iterations']for x in parts)
 row=dict(firmware=fw,stage=stage,guests=5,pairs=len(parts),scans_per_implementation=count,lower_in_pairs=sum(v['new_cpu_s']<v['base_cpu_s'] for v in parts),lower_in_rounds=0)
 for n in range(1,6):
  rr=[v for v in parts if v['round']==n]
  if sum(v['new_cpu_s']for v in rr)<sum(v['base_cpu_s']for v in rr):row['lower_in_rounds']+=1
 for key in ('cpu','user','system'):
  for mode in ('base','new'):
   col=mode+'_'+key+'_s';row[mode+'_avg_'+key+'_ms_per_scan']=round(1000*sum(v[col]for v in parts)/count,5)
  row['total_'+key+'_saving_pct']=round(100*(1-sum(v['new_'+key+'_s'] for v in parts)/sum(v['base_'+key+'_s']for v in parts)),2)
 row['median_paired_delta_ms_per_scan']=round(st.median(t['delta_cpu_ms_per_scan']for t in parts),5)
 row['median_base_rows']=st.median(t['base_rows']for t in parts)
 row['median_new_rows']=st.median(t['new_rows']for t in parts)
 summary.append(row)
 print(fw,stage,row['base_avg_cpu_ms_per_scan'],row['new_avg_cpu_ms_per_scan'],row['total_cpu_saving_pct'],row['lower_in_pairs'],row['lower_in_rounds'])
table('socket-paired-summary',summary)
save('socket-rechecks',dict(guests=len(seen),pairs=len(stats),tests_each=sum(t['iterations']for t in stats),firmware_order_alternated=True,first_round_included=True,all_orders=True,all_matched=True,driver_sha256=sha(w/'bin/socketsFollow14.py'),host_samples_sha256=sha(w/'logs/during-portsFollow-v14.jsonl')))
