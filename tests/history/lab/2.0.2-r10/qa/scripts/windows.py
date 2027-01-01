if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,collections,json,itertools
def read(f):return list(csv.DictReader(open('evidence/report/'+f+'.tsv'),delimiter='\t'))
def write(f,t,items):
 with P('checks',f+'.tsv').open('w') as d:
  w=csv.writer(d,delimiter='\t',lineterminator='\n');w.writerow(t.split());w.writerows(items)
def log(d,n):
 p=d/(n+'.jsonl')
 return [json.loads(x) for x in p.read_text().splitlines() if x.endswith('}')]if p.exists()else []
folder=P('evidence/vm/runs')
connect=[];edits=[];gaps=[];init=[];ports=[]
for q in read('runs'):
 if q['outcome']!='pass':continue
 scene=q['scene'];key=q['id']
 base=folder/q['run']
 d=base/('peer' if scene=='bootpair'else q['fw'])/'evidence'
 r=lambda f:log(d,f)
 if scene=='bootpair':
  a={k['tag']:k['source']for k in r('arrivals')}
  def flag(s):return ''.join('1' if k['echo']else'0' for k in s['probes'])
  sent=r('sent');t=sent[0]['start']
  if key=='paired-swap':
   assert all(a.get(k['tag'])== (('9.9.9.20'if k['version']=='4'else 'fd77:88::2')if k['echo']else None)for row in sent for k in row['probes'])
  for f,g in itertools.groupby(sent,key=flag):
   rows=list(g)
   edits.append([key,round(rows[0]['start']-t,3),round(rows[-1]['start']-t,3),len(rows),f])
  left=None;failed=[]
  for row in sent:
   if flag(row)=='1111':
    if left and failed:gaps.append([key,len(failed),sum(flag(k).count('0') for k in failed),round(row['start']-left['start'],3)])
    failed=[];left=row
   else:failed.append(row)
 if scene=='flow':
  marks={k['step']:k['t']for k in r('milestones')}
  lo=marks['phase:cut'];mid=marks['phase:return'];hi=marks['phase:back']
  rec={x['tag']:x['t']for x in r('arrivals')}
  points=r('established')
  timeout=90 if key=='recheck-patient-peer'else 12
  for name in ['4tcp','4udp','6tcp','6udp']:
   part=[x for x in points if x['v']+x['proto']==name]
   assert len({q['port'] for q in part})==1
   warm=[q for q in part if q['stage']=='online'and q.get('ok')]
   assert warm
   blocked=[q for q in part if q['stage']=='cut'];after=[q for q in part if q['stage']=='back']
   arrived=[rec[q['tag']] for q in blocked if q['tag'] in rec]
   restored=[q for q in after if q.get('ok')]
   errors=collections.Counter(q.get('error','bad response')for q in after if not q.get('ok'))
   connect.append([key,name,timeout,round(mid-lo,2),len(blocked),sum(int(q.get('ok',False)) for q in blocked),sum(k<mid for k in arrived),sum(k>=mid for k in arrived),sum(k>=hi for k in arrived),len(after),len(restored),round(restored[0]['t']-hi,3) if restored else '-',' '.join(f'{k}={v}'for k,v in errors.items())])
 if scene in ('house','houseweb'):
  s=r('status');z=r('ping')
  for name in ['gateway4','gateway6','wan4','wan6']:
   section=[q for q in z if q['target']==name]
   failures=[q for q in section if not q['ok']]
   if not failures:
    init.append([key,name,len(section),0]);continue
   before=max(x['start']for x in section if x['ok']and x['start']<failures[0]['start'])
   after=min(x['start']for x in section if x['ok']and x['start']>failures[-1]['start'])
   sample=[x['value']for x in s if before<=x['t']<=after]
   init.append([key,name,len(section),len(failures),round(after-before,3),' '.join(sorted({v for x in sample for v in x.get('block_reasons',[])}))])
 if scene=='cycle' and key.startswith('matrix-'):
  names=['luci-app-passwall','luci-app-passwall2','luci-app-nikki','luci-app-openclash','luci-app-homeproxy','sing-box','xray-core','mihomo','nikki']
  pkg=[v for v in (d/'packages-after').read_text().splitlines() if v.split(' - ')[0] in names]
  cores=[v.strip()[:110]for v in (d/'versions').read_text().splitlines()if v.lower().startswith(('sing-box version','xray ','mihomo ','clash meta '))]
  ports.append([q['fw'],q['client'],' / '.join(pkg),' / '.join(cores)])
write('recovery','id channel idle_timeout_s held_s sends echo_during received_before_release received_later of_which_after_confirm after_attempts after_ok first_valid_reply_s errors',connect)
write('paired-paths','id first_send_s last_send_s rows v4tcp_v4udp_v6tcp_v6udp',edits)
write('switch','id partial_or_failed_rounds missing_probe_replies full_success_send_gap_s',gaps)
write('ping-start','id target total missing success_gap_s reason',init)
write('clients','firmware client packages binary_output',sorted(ports))
print('switch',gaps)
for v in connect:print(*v)
