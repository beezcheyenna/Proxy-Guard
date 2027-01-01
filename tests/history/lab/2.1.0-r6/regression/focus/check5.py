if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,csv,collections,hashlib,json,math,statistics
from pathlib import Path as P
from inspectr5 import items
dest=P('report')
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_text())
def save(path,rows):
 if not rows:return
 with (dest/(path+'.tsv')).open('w')as f:
  w=csv.DictWriter(f,fieldnames=rows[0].keys(),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
def logs(d,name):
 f=d/(name+'.jsonl')
 return [json.loads(q) for q in f.read_text().splitlines()] if f.exists() else []
def finite(a):
 return len(a),round(statistics.median(a),3),round(sorted(a)[math.ceil(len(a)*.95)-1],3),round(max(a),3),sum(t>40 for t in a)
def label(fw,cli,kind,jobs):
 if cli=='nkr' and kind=='tun-candidate':return 'Nikki Mihomo TUN'
 if cli=='pwsr' and kind=='update-candidate' and fw=='ow24':return 'PassWall sing-box replacement'
 if cli=='p2s' and fw=='ow24' and jobs in [3,6]:return 'PassWall2 sing-box CPU '+str(jobs)
 if cli=='pwxr' and fw=='is24' and kind=='ss-candidate' and jobs==6:return 'PassWall sslocal CPU 6'
 return None
v4='6bc51a3e78aee04ed232134576f52bbbe9403d77144081c7a1d1b8b700637c06'
v5='8fa64fa3e44b644eaf585f3790c19500daca876917953e0440909d4a8b1470a4'
final='--final' in sys.argv
cases=[];extras=[];power=[];links=[];valid=set();tests=[];actual=[]
for file in sorted(P('focus/runs').glob('*/case.json')):
 c=read(file);fw=c['fw'];g=c[fw];r=c['result'];key=file.parent.name[-8:];d=file.parent/fw/'evidence'
 print(key,fw,c['client'],c['script'],c['scenario'],r,c['variant'])
 if r=='in-progress':
  assert not final;continue
 assert c['ipk']=={'2.1.0-r4':v4,'2.1.0-r6':v5}[c['variant']]
 assert g['boot'] and g['exit']==0 and g['started']<g['stopped']
 cmd=g['command']
 assert cmd[cmd.index('-nic')+1]=='none' and '-nodefaults' in cmd
 nic=[cmd[i+1]for i,x in enumerate(cmd)if x=='-netdev']
 assert len(nic)==1 and nic[0].startswith('stream,') and 'addr.type=unix' in nic[0]
 assert not P(nic[0].split('addr.path=')[1]).parent.exists()
 assert all(P(f).is_file() and not P(f).stat().st_mode&0o222 for f in g['base_chain'])
 rec=dict(id=key,fw=fw,client=c['client'],script=c['script'],trial=c['scenario'],rev=c['variant'],result=r,ipk=c['ipk'],isolated=True,stopped=True,verified=c.get('verified',False))
 cases.append(rec)
 if r!='executed':
  assert key in ('754ca84b','13664564')
  if key=='754ca84b':
   post=logs(d,'after');assert len(post)==7 and all(q['holding'] and q['trip']>q['old'] and not q['rc'] and q['last'][q['kind']] and 'br-lan'not in q['gate'] for q in post[:6])
   assert post[6]['trial']=='03-manager'and post[6]['rc']!=0 and (d/'03-manager-measure.json').stat().st_size==0 and 'no path tcp4 18/18' in (d/'03-manager-stderr.txt').read_text()
   continue
  assert key=='13664564' and c['script']=='link5'
 else:
  assert rec['verified'];valid.add(key)
 if c.get('from'):
  install=read(d/'install.json')
  assert c['from']=='2.1.0-r4' and install['package_sha256']==v5 and install['release']==5 and len(c['tests'])==13 and not any(c['tests'].values())
  continue
 for k,f in [('guest/measure.py','measure.py'),('guest/bench','bench')]:
  assert c['kit'][k]==sha(P('vm')/c['script']/'client'/f)
 if c['script']=='restore5':
  assert logs(d,'policy') and len(logs(d,'link-test'))==3
 elif c['script']=='link5':
  a,=logs(d,'overhead')
  assert a['gate'] and a['samples']==a['stable']==401 and a['span_ns']>=39900000000
  assert 0<a['cpu_ns']<a['span_ns'] and a['workers']>=4
  power.append(dict(id=key,fw=fw,client=c['client'],rev=c['variant'],seconds=round(a['span_ns']/1e9,2),percent=round(a['percent'],4),sampled_threads_percent=round(a['thread_observed_percent'],4),stable=a['stable'],workers=a['workers'],watch=a['watch']))
 else:
  n=len(list(d.glob('*-measure.json')))
  if c['scenario']=='update-candidate':
   post=[q for q in logs(d,'update')if q['tag']=='after']
   assert len(post)==n and all(q['holding'] and not q['gate'] and q['last']['core']for q in post)
   assert n==len(logs(d,'replacement')) and all(q['unchanged'] for q in logs(d,'replacement'))
  else:
   post=logs(d,'after')
   assert len(post)==n and all(q['rc']==0 and q['holding']and q['trip']>q['old'] and 'br-lan' not in q['gate'] and q['last'][q['kind']]for q in post)
   if c['script']=='load5':assert len(logs(d,'cpu'))==n
 if c['script']=='restore5' or key=='13664564':
   before,down,after=logs(d,'link-test')
   assert before['action']=='foreign' and before['before']==before['after'] and before['gate']
   assert down['action']=='down' and not down['gate'] and down['active'] and down['holding']
   if c['variant']=='2.1.0-r6':assert down['event']and down['cause']['source']=='tunnel'
   assert after['action']=='restored' and after['same']
   if key=='13664564':assert after['holding'] and after['state']=='blocked'
   else:
    assert after['state']=='allowing' and not after['holding']
   v=read(d/'link-timings.json')
   assert v['exit_ns']==0 and v['pid']==down['pid']
   assert set(v['paths'])=={'tcp4','tcp6','udp4','udp6'}
   assert all(b['end_tx']>v['flush_ns']+130000000 and b['sent']-b['last']>12 for b in v['paths'].values())
   links.append(dict(id=key,fw=fw,version=c['variant'],unrelated_ok=True,same_process=True,down_seen=True,after=after['state'],missing=after.get('missing'),recheck=after.get('elapsed'),last_ok_ms=round((max(b['last_tx'] for b in v['paths'].values())-v['down_ns'])/1e6,6),cut_ms=round((max(b['first_missing_tx'] for b in v['paths'].values())-v['down_ns'])/1e6,6),cause=down['cause']))
for q,d,f,m in items():
 if q['g']=='focus'and q['id'] not in valid and q['id']!='754ca84b':continue
 key=label(q['fw'],q['client'],q['kind'],q['cpu']) if q['label'].endswith('core') else None
 if q['g']=='load' and q['label']!=('05-core' if q['cpu']==3 else '02-core'):key=None
 q.update(category=key or '',hash=sha(f))
 if q['g']=='focus':
  assert set(m['paths'])=={'tcp4','tcp6','udp4','udp6'}
  assert all(a['sent']-a['last']>12 and a['end_tx']>m['flush_ns']+130000000 and a['last']>=35 and a['end_tx']>a['first_missing_tx']>a['last_tx'] and a['holes']==0 for a in m['paths'].values()),f
  if q['cpu']:
   job=next(s for s in logs(d,'cpu')if s['trial']==q['label'])
   assert len(job['info'])==q['cpu']and all(float(k.split()[0])<m['kill_ns']/1e9<float(k.split()[1]) for k in job['info'])
  extras.append(q)
 if key:tests.append(q)
 actual.append(q)
save('r5-extra-guests',cases);save('r5-focused-exits',extras);save('r5-cpu-check',power);save('r5-tun-only',links)
save('r5-five-scenarios',tests);save('r5-all-cutoffs',actual)
print('TOTAL / median / p95 / max / over40')
for category in sorted({t['category']for t in tests}):
 subset=[t for t in tests if t['category']==category]
 print(category,finite([t['firstmiss'] for t in subset]),'sent_after_40',sum(v['lastok']>40 for v in subset))
for scope in ['suite','extra','all']:
 sel=[q for q in actual if scope=='all' or (q['g']=='focus')==(scope=='extra')]
 if not sel:continue
 print(scope,finite([t['firstmiss']for t in sel]),'confirmed',sum(v['lastok']>40 for v in sel),'before pidfd',sum(v['post']<0 for v in sel),'after',finite([t['post']for t in sel]))
if final:
 assert all(any(t['result']=='executed' and all(t[k]==c[k]for k in ('client','fw','trial','rev')) and (t['script']==c['script'] or (c['id']=='13664564' and t['script']=='restore5' and t['id']=='a574467a')) for t in cases)for c in cases)
 assert len(links)==3 and len(power)==4 and len(valid)==14
 assert len(extras)==63 and len(actual)==349 and len(tests)==36 and len({t['hash']for t in actual})==349
 assert sum(t['g']!='focus'for t in tests)==5
 print('PASS additional trials, recovery, CPU, direct r4 upgrades, isolated KVM and hashes')
