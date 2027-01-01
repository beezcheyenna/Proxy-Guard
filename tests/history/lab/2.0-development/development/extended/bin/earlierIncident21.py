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



import datetime
def date(t):return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds')
def metrics(base,intervals):
 found={i:[] for i in intervals}
 a=None
 with (base/'logs/host-full-v14.jsonl').open('rb')as f:
  for line in f:
   if not line.endswith(b']\n'):continue
   t=float(line[1:line.index(b',')])
   if t<min(intervals.values())-30:continue
   if t>max(intervals.values())+12:break
   b=json.loads(line)
   if a and b[1]>a[1]:
    delta=[n-o for n,o in zip(b[3][0],a[3][0])]
    cpu=100-100*(sum(delta[3:5])+delta[7])/max(1,sum(delta[:8]))
    sec=b[1]-a[1]
    for i,finish in intervals.items():
     if not finish-19<t<finish+2 or i not in a[4]or i not in b[4]:continue
     if not ((.4 if base.name=='next17'else .75)<=sec<=(.62 if base.name=='next17'else 1.25) and a[2]<=250 and b[2]<=250):continue
     vals={k:(u,v)for k,u,v in a[4][i][6]}
     wait=sum(zz-vals[k][1]for k,z,zz in b[4][i][6]if k in vals)/1e6
     used=sum(z-vals[k][0]for k,z,zz in b[4][i][6]if k in vals)/1e6
     found[i].append(dict(utc=date(t),wait=round(wait,4),run=round(used,4),cpu=round(cpu,3),host_pressure=round((b[3][2][0]-a[3][2][0])/10000/sec,2),sample_s=round(sec,3),guest_name=i))
   a=b
 return found
outcomes=[];notes=[];breakdown=[];traces=[]
for build,base in [('previous_installer',w.parent/'next17'),('previous_confirmation',w.parent/'release17'),('final',w)]:
 folder=base/'artifacts/v14';intervals={}
 for name in ['extended','extendedRetry','extendedCatch','extendedIS','elapsed18','recheckIS25','sustainIS25']:
  prog=folder/'campaigns'/name/'progress.json'
  if not prog.is_file():continue
  for r in read(prog):
   if r['state']!='review':continue
   job=name+'/'+str(r['index']).zfill(3);fw=r['args'][0];d=folder/'runs'/r['ref']
   mf=d/'manifest.json';m=read(mf)
   assert not m['ok']and m['id']==r['ref']and m['fw']==fw
   e=d/'evidence/steady'
   if not (e/'complete.json').is_file():
    assert build=='previous_confirmation'and job=='extended/001' and not m.get('start')and not m.get('pid')
    raw=P(r['log']).read_text();assert 'FileNotFoundError' in raw
    notes.append(dict(build=build,case=job,firmware=fw,reason='Missing offline test media before VM launch',log_sha256=sha(P(r['log'])),replacement='extendedCatch/000'))
    continue
   assert m['stopped'] and m['powered_off'] and m['status']==0 and m['test_rc']==1 and m['kvm']['enabled']and not m.get('export_error')
   c=read(e/'complete.json');s=read(e/'samples.json');z=s[-1]
   assert c['original_configuration_restored'] and not c['ok']and c['passive']['completed']
   assert "assert all(row['wire'].values())"in c['error']
   assert all(all(t['wire'].values())for t in s[:-1])and not all(z['wire'].values())
   samples=[json.loads(l)for l in (e/'passive.jsonl').read_bytes().splitlines()]
   assert len(samples)==c['passive']['samples']
   stat=z['status'];fast=stat['fast_watch'];detail=z['wire_detail'];fd=fast.get('phase')
   path=next((v for v in samples[-35:]if v[2]and v[2][5]=='path'),None)
   special=(build=='final'and job=='recheckIS25/000')
   on_time=(build=='previous_installer'and job=='extended/001'and fw=='ow25')
   verification=(build=='previous_confirmation'and job=='extended/002'and fw=='im24')
   assert ((stat['enforcement']=='blocked'and (fd in ('sensitive','delay')or (special and fd=='normal'and path) or verification and fd=='normal'))or (on_time and stat['enforcement']=='allowing'and fd=='normal')),(job,fd)
   available=z['live_after_failure']['enforcement']
   assert z['supervision']['restart_count']==s[0]['supervision']['restart_count']
   later=next((r for r in samples[-48:]if r[7] and r[7][1]==fd and r[7][2]is True),None)
   prior=next((v for v in reversed(samples) if v[7] and v[7][1]=='normal'and not v[7][2]and v[7][9]=='applied'),None)
   if on_time:
    assert stat['phase']=='healthy'and not stat['block_reasons'] and available=='allowing'
    assert all(v[7]and v[7][1]=='normal'and not v[7][2]and v[7][9]=='applied'for v in samples[-48:])
    assert all(z['wire'][k]and detail[k]['finished']-detail[k]['started']>=2.8 for k in ('tcp4','tcp6'))
    assert all(not z['wire'][k] and detail[k].get('error')=='timed out'for k in ('udp4','udp6'))
    later=samples[-1]
   if verification:
    assert stat['phase']=='recovering'and stat['block_reasons']==['permit']and available=='allowing'
    later=next(v for v in samples[-35:]if v[7]and v[7][9]=='revoked')
    prior=next(v for v in reversed(samples)if v[1]<later[1]and v[7]and v[7][1]=='normal'and not v[7][2] and v[7][9]=='applied')
    good=next(v for v in samples[-35:]if v[7]and v[7][9]=='applied'and v[1]>later[1])
    assert good[2][1]=='healthy'and all(v[7][1]=='normal'for v in samples[-35:]if v[7])
   if special:
    assert path and fw=='is25'and stat['phase']=='recovering' and stat['block_reasons']==['permit']
    later=next(v for v in samples[-35:]if v[7]and v[7][9]=='revoked')
    prior=next(v for v in reversed(samples) if v[1]<later[1]and v[7] and v[7][1]=='normal'and not v[7][2]and v[7][9]=='applied')
    good=next(v for v in samples[-35:]if v[7]and v[7][9]=='applied'and v[1]>later[1])
    assert path[1]<=later[1]<good[1]and not later[7][2]and later[7][1]=='normal'
    assert good[2][1]=='healthy'and good[8][1]=='healthy'and good[2][7]>path[0]
    assert all(x[7][1]=='normal'for x in samples[-35:]if x[7])
    table('revalidation-timeline',[dict(job=job,run=m['id'],guest_up=round(v[0],3),utc=date(v[1]),worker_phase=v[2][1],waiting=v[2][5],heartbeat=v[8][1],healthy=v[8][3],watcher=v[7][1],holding=v[7][2],service_permit=v[7][9],applied_utc=date(v[7][12]))for v in samples[-35:]])
   assert prior and later
   if build=='final':
    assert (fd=='sensitive'or special) and available=='allowing'
    assert z['wire']==dict(tcp4=True,udp4=False,tcp6=True,udp6=False)
    assert all(detail[k].get('error')=='timed out'for k in ['udp4','udp6'])
    assert all(v[7][1]!='delay'for v in samples[-25:]if v[7])
   intervals[d.name]=c['finished']
   item=dict(path_reverification=special,build=build,job=job,firmware=fw,run=d.name,requested_s=c['duration_seconds'],wire_windows=len(s),fully_passing_full_windows=len(s)-1,lost_exchanges=sum(not x for x in z['wire'].values()),elapsed_s=round(z['elapsed'],3),first_observed_hold_utc=('' if on_time else date(later[1])),observed_withdrawal=not on_time,normal_phase_recovery=bool(verification or special),ended_utc=date(c['finished']),worker_state=stat['phase'],last_enforcement=stat['enforcement'],fast_phase=fd,live_after_failure=available,prior_fast=prior[7][0],held_fast=None if on_time else later[7][0],previous_service_near_s=round(later[1]-prior[7][12],2) if prior[7][12]and not on_time else None,max_observer_gap_s=c['passive']['max_gap_s'],config_restored=c['original_configuration_restored'],restarts=z['supervision']['restart_count']-s[0]['supervision']['restart_count'],manifest_sha256=sha(mf),guest_sha256=m['tester_sha256'],observations_sha256=sha(e/'passive.jsonl'),requests_sha256=sha(e/'samples.json'),summary_sha256=sha(e/'complete.json'))
   for k in ['tcp4','tcp6','udp4','udp6']:
    item[k]=z['wire'][k];item[k+'_ms']=round(1000*(detail[k]['finished']-detail[k]['started']),3)
   outcomes.append(item)
 if intervals:
  offsets=metrics(base,intervals)
  for entry in [t for t in outcomes if t['build']==build]:
   a=offsets[entry['run']]
   assert len(a)>=7,(entry['run'],len(a));traces.extend(a)
   entry.update(max_host_cpu_percent=max(v['cpu']for v in a),max_host_cpu_pressure_percent=max(v['host_pressure']for v in a),max_vm_thread_wait_s_per_s=round(max(v['wait']/v['sample_s']for v in a),2),sum_vm_thread_wait_s=round(sum(v['wait']for v in a),2))
   print(build,entry['firmware'],entry['first_observed_hold_utc'],entry['fast_phase'],entry['previous_service_near_s'],entry['max_host_cpu_pressure_percent'],entry['sum_vm_thread_wait_s'])
assert len(notes)==1
records=[]
for k in ['pool18','poolB18']:
 for line in (w/'logs'/(k+'.jsonl')).read_bytes().splitlines():
  p=json.loads(line)
  records.append(dict(stage=k,run=p['run'],original_cpu=' '.join(map(str,p['prior'])),new_cpu=' '.join(map(str,p['allocated'])),changed_utc=date(p['time'])))
assert len(records)==23
recent=[t for t in outcomes if t['build']=='final']
if not os.getenv('INTERIM'):
 records2=read(dest/'verified-extended.json')
 for item in outcomes:
  match,=[t for t in records2 if t['firmware']==item['firmware']]
  assert match['start']>read(w/'artifacts/v14/runs'/item['run']/'manifest.json')['end'] if item['build']=='final'else True
  item['final_completed_run']=match['id']
 assert len(records2)==6
table('extended-interruptions',outcomes);table('extended-host-timing',traces);table('long-run-affinity',records)
save('extended-review',dict(prior_prelaunch=notes,final_interrupted_attempts=len(recent),final_udp_missed=sum((not t['udp4'])+(not t['udp6'])for t in recent),final_path_recheck=sum(t['path_reverification']for t in recent),final_live_allowed_after=sum(t['live_after_failure']=='allowing' for t in recent),final_failed_during_service_hold=sum(t['fast_phase']=='sensitive'for t in recent),earlier_interrupted=len(outcomes)-len(recent),time_scope='Per-VM host samples from 19 seconds before the failed run finished through 2 seconds after. Use nominal 0.5 s or 1 s intervals with reads at most 250 ms. Per-thread waits can overlap. Correlation does not establish a single cause.',pool_scope='Affinity updates applied to running offline test guest processes only. Later tests launched using their declared allocation.'))
