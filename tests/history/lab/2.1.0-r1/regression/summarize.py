if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,statistics,hashlib,math,collections,re
r=P('report')
def j(p):return json.loads(p.read_text())
def lines(p):return list(map(json.loads,p.read_text().splitlines()))
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def table(name):
 with (r/name).open()as h:return list(csv.DictReader(h,delimiter='\t'))
def save(name,rec):
 with (r/name).open('w')as f:
  w=csv.DictWriter(f,fieldnames=rec[0],delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rec)
ps=[];t=table('results.tsv')
for key in ['switch-on','on-restart','on-fw4','sink-drop','sink-restore','switch-off']:
 a=[s for s in t if s['phase']==key];print(key,len(a),sum(s['enforcement']=='allowing' for s in a))
m=table('restart-followup.tsv')
for category in ('short','normal'):
 sub=[z for z in m if (z['lab']=='policy27')==(category=='normal')]
 rest=[z for z in sub if re.fullmatch(r'on-restart|restart-\d+',z['phase'])]
 if not rest:continue
 assert all(z['enforcement']=='allowing' for z in rest)
 times=[float(z['first_allow'])for z in rest]
 print(category,'attempts',len(sub),'restarts',len(rest),'initial allow',min(times),statistics.median(times),max(times))
 if category=='normal':
  for z in sub:print(z['fw'],z['phase'],z['enforcement'],z['first_allow'])
vs=[q for q in j(r/'verification.json')['runs']]
print('port-return to sink across first six',min(round(v['sink_back_s']-v['up_s'],3)for v in vs),max(round(v['sink_back_s']-v['up_s'],3)for v in vs))
for group in ['pw27','extra27','stress27','strict27','policy27']:
 for f in sorted(P(group,'runs').glob('*/case.json')):
  c=j(f);fw=c['fw'];k=f.parent.name[-8:];d=f.parent/fw/'evidence'
  if c['result']!='executed':continue
  e=lines(d/'samples.jsonl');recv={row['tag']for row in lines(d/'arrivals.jsonl')}
  obs=lines(d/'signals.jsonl');assert any(z['kind']=='drop' for z in obs)
  for z in e:
   if z['key']!='during-restart':continue
   assert z['paths']==['silent']*4 and not any(p['tag'] in recv or p['echo']for p in z['probes'])
   ps.append(dict(run=k,group=group,fw=fw,core=c['client'],mode=c['scenario'],sent=len(z['probes']),received=0,paths=','.join(z['paths'])))
  files=j(P('candidate/files.json'))['luci-app-proxy-guard']['files']
  stamp=(d.parent/'modules.sha').read_text().splitlines()
  for s in stamp:
   h,p=s.split();assert h==next(v for path,v in files.items() if path.endswith(p[1:]) ),(p,h)
  assert len(stamp)>=8
save('inflight.tsv',ps);print('runs',len(ps),'sent',sum(z['sent']for z in ps),'received',sum(z['received']for z in ps))
cmds=[x.split()for x in P('logs/regression_jobs.log').read_text().splitlines() if ' end ' in x]
assert len(cmds)==36 and [z[2]for z in cmds if z[3]!='0']==['ow24-integration']
empty=[]
for fn in sorted(P('vm/runs').glob('*/*/evidence/authenticated.log')):
 k=fn.parts[2][-8:];entry=None
 for x in fn.read_text().splitlines():
  if x.startswith('SOCKS port empty '):entry=x.split()[-1];continue
  if x.startswith('empty ['):
   a=re.search(r"^empty \[(.+?)\] (\d+) \[",x)
   empty.append(dict(id=k,fw=fn.parts[3],port=entry or 'unrecorded',connections=int(a[2]),dns="cloudflare-dns.com" in x,result=a[1]))
save('ech-empty.tsv',empty)
assert [(x['port'],x['connections'],x['dns'])for x in empty if x['id']=='ebff4fdf']==[('22413',2,False),('22414',3,True)]
assert [(x['port'],x['connections']) for x in empty if x['id']in ('8f552e91','012bf5cc')]==[('22414',3)]*2
print('PASS authentication cache control')

