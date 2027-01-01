if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

import datetime as dt
early=os.getenv('INTERIM')=='1'
def stamp(t):
 return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat(timespec='milliseconds')if t is not None else ''
rows=[];ndig=[];gaps=[]
for scope,lab in [('earlier','steady17'),('current','verified17')]:
 base=w.parent/lab
 root=base/'artifacts/v14'
 db=base/'logs/host-full-v14.jsonl'
 capture=[]
 for f in sorted(root.glob('campaigns/*/progress.json')):
  series=f.parent.name
  if not series.startswith(('extended','shortPackets','longPair')):continue
  if scope=='earlier'and not series.startswith('extended'):continue
  for a in read(f):
   if a['state']not in ('passed','review'):
    assert early,(series,a['state'])
    continue
   k=a['ref'];fw=a['args'][0];d=root/'runs'/k;e=d/'evidence';u=e/'steady';m=read(d/'manifest.json')
   assert m['test']=='steady_state' and m['fw']==fw and m['id']==k and m['stopped'] and m['kvm']['enabled']
   data=read(u/'samples.json')if (u/'samples.json').is_file()else []
   q=data[-1]if data else {}
   last=q.get('status')or{};live=q.get('live_after_failure')or{}
   logs=(e/'system.log').read_text(errors='replace')if (e/'system.log').exists()else ''
   ticks=[float(i)/1e9 for i in re.findall(r'clocksource: Long readout interval[^\n]*?cs_nsec:\s*(\d+)',logs)]
   file=u/'passive.jsonl';maxgap=begin=end=None;start=finish=None
   if file.is_file():
    prior=None
    with file.open('rb')as fh:
     for line in fh:
      if not line.strip():continue
      obj=json.loads(line)
      if prior and (maxgap==None or obj[0]-prior[0]>maxgap):
       maxgap=obj[0]-prior[0];begin=prior[1];end=obj[1]
      prior=obj
   summary=last.get('sampled_at')
   if maxgap and maxgap>=2.0:
    start=begin-1;finish=end+1
   elif summary and a['state']=='review':start=summary-10;finish=summary+10
   t=e/'test.log';msg=t.read_text(errors='replace')if t.exists()else ''
   row=dict(scope=scope,firmware=fw,job=series+'/%03d'%a['index'],run=k,status=a['state'],expected_duration_s=m.get('duration_seconds')or 1200,sample_count=len(data),last_observation_utc=stamp(summary),observed_policy=last.get('enforcement',''),post_miss_live_policy=live.get('enforcement',''),last_unanswered_probes=' '.join(n for n,v in q.get('wire',{}).items()if not v),process_stat_missing=bool(re.search(r'FileNotFoundError:.*?/proc/\d+/stat',msg)),passive_max_interval_s=round(maxgap,4)if maxgap is not None else '',passive_interval_start_utc=stamp(begin),passive_interval_end_utc=stamp(end),clocksource_warnings=len(ticks),largest_kernel_interval_s=round(max(ticks),4)if ticks else '',kernel_rcu_stall='self-detected stall on CPU'in logs or 'detected stalls on CPUs'in logs,queued_self_heal=(e/'runtime/supervision-events.jsonl').exists()and 'self_heal_queued'in (e/'runtime/supervision-events.jsonl').read_text(errors='replace'),host_window_start_utc=stamp(start),host_window_end_utc=stamp(finish),host_samples=0,host_mean_pct='',host_max_pct='',host_max_observer_gap_s='',vm_cpu_s_per_s='',manifest_sha256=sha(d/'manifest.json'),guest_log_sha256=sha(e/'system.log')if logs else '',passive_sha256=sha(file)if file.is_file()else '',test_log_sha256=sha(t)if t.is_file()else '')
   rows.append(row)
   if start is not None:capture.append((row,start,finish,[]))
   nft=u/'nft-at-failure.json'
   if nft.exists():
    for v in read(nft)['nftables']:
     rule=v.get('rule')
     if not rule:continue
     exp=rule['expr']
     for it in exp:
      c=it.get('counter')
      if not c or not isinstance(c,dict)or not c.get('packets'):continue
      gate=next((h['match']['right']for h in exp if str(h.get('match',{}).get('right','')).startswith('@')),'')
      ndig.append(dict(scope=scope,job=row['job'],run=k,chain=rule['chain'],gate=gate,packets=c['packets'],bytes=c['bytes'],drop=any('drop'in h for h in exp),snapshot_sha256=sha(nft)))
 if db.is_file() and capture:
  with db.open('rb') as f:
   for ln in f:
    if not ln.endswith(b'\n'):continue
    first=float(ln[1:ln.find(b',')])
    hits=[seq for row,l,h,seq in capture if l<=first<=h]
    if hits:
     v=json.loads(ln)
     for seq in hits:seq.append(v)
  for row,l,h,seq in capture:
   util=[];cpu=[];intervals=[]
   for x,y in zip(seq,seq[1:]):
    z=y[0]-x[0];intervals.append(z)
    dx=[a-b for a,b in zip(y[3][0],x[3][0])]
    if z<=0 or sum(dx[:8])<=0:continue
    util.append(100*(1-(dx[3]+dx[4])/sum(dx[:8])))
    p=x[4].get(row['run']);q=y[4].get(row['run'])
    if p and q:cpu.append(((q[1]+q[2]-p[1]-p[2])/os.sysconf('SC_CLK_TCK'),z))
   if util:row.update(host_samples=len(util),host_mean_pct=round(statistics.mean(util),2),host_max_pct=round(max(util),2),host_max_observer_gap_s=round(max(intervals),4),vm_cpu_s_per_s=round(sum(a for a,_ in cpu)/sum(b for _,b in cpu),3)if cpu else '')
assert rows and len(rows)==len({v['run']for v in rows})
abnormal=[v for v in rows if (v['largest_kernel_interval_s']or 0)>15 or v['kernel_rcu_stall']]
for r in abnormal:print(r['scope'],r['job'],r['firmware'],r['passive_max_interval_s'],r['largest_kernel_interval_s'],r['kernel_rcu_stall'],r['host_samples'],r['host_mean_pct'],r['vm_cpu_s_per_s'])
print('checked',len(rows),'nonzero counters',len(ndig))
if not early:
 assert sum(v['scope']=='current'and v['status']=='passed'and v['expected_duration_s']==21600 for v in rows)==6
 assert all(any(v['scope']=='earlier'and v['firmware']==fw and (v['largest_kernel_interval_s']or 0)>50 for v in rows)for fw in ('is24','is25'))
table('sustained-clock-observations',rows)
if ndig:table('sustained-nft-counters',ndig)
save('sustained-clock-scope',dict(trials=len(rows),kernel_interval_over_15s_or_rcu_stall=[r['run']for r in abnormal],nonzero_counters=len(ndig),scope='Earlier runs use the preceding package only. Long trials use a passive in-guest sampler. Host window statistics refer to the largest such interval over two seconds or, where unavailable on failed trials, the last status observation. Host samples can be incomplete. Kernel warnings refer to the whole guest log. Counters are cumulative, do not identify individual payloads and may refer to other packets. No trial receives credit here.'))
