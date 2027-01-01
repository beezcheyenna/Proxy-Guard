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
     if not (.75<=sec<=1.25 and a[2]<=250 and b[2]<=250):continue
     vals={k:(u,v)for k,u,v in a[4][i][6]}
     wait=sum(zz-vals[k][1]for k,z,zz in b[4][i][6]if k in vals)/1e6
     used=sum(z-vals[k][0]for k,z,zz in b[4][i][6]if k in vals)/1e6
     found[i].append(dict(utc=date(t),wait=round(wait,4),run=round(used,4),cpu=round(cpu,3),host_pressure=round((b[3][2][0]-a[3][2][0])/10000/sec,2),sample_s=round(sec,3),guest_name=i))
   a=b
 return found

def utc(t):return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='milliseconds')
def lines(f):
    return [json.loads(l)for l in f.read_bytes().splitlines()if l.strip()]if f.is_file()else []
def brief(x):
    s=x['status'];g=s.get('fast_watch')or{}
    return [s.get('phase'),s.get('enforcement'),g.get('phase'),g.get('stable_elapsed'),g.get('permit_remaining'),s.get('last_probe_ok'),s.get('probe_waiting')]
records=[];spans={};repeat={};missing=[];jobs=[];uncertain=[]
for path in sorted((o/'campaigns').glob('*/progress.json')):
    for row in read(path):
        args=row['args'];name=path.parent.name+'/'+str(row['index']).zfill(3)
        if args[1]!='client_pair' or row['state']not in ('review','passed'):continue
        jobs.append((row['end'],name,row))
for end,name,row in sorted(jobs):
    fw,_,client=row['args'];rid=row['ref'];d=o/'runs'/str(rid);mf=d/'manifest.json'
    m=read(mf)if mf.is_file()else {}
    if row['state']=='passed':
        assert m['ok']and m['powered_off']and m['status']==m['test_rc']==0 and m['kvm']['enabled']
        r=read(d/'evidence/native-client-pair-result.json')
        assert r['ok']and r['case']==client and r['reset']['status']=='verified'
        assert r['mode_order']==['public','web'] and all(v['ok'] and v['test_processes_drained']and v['coverage_scope']=='full'and v['checks']>=30 for v in r['modes'].values())
        for rr in records:
            if rr['profile']==client and rr['firmware']==fw and row['start']>rr['end_epoch']:rr['successful_repeats'].append(name)
        continue
    e=d/'evidence';pair=e/'client-pair';file=e/'test.log'
    test=file.read_text(errors='replace')if file.is_file()else ''
    for mode in ('public','web'):
        dd=pair/mode;log=dd/'guest.log';status=dd/'pg-native-status-history.jsonl';flow=dd/'pg-native-flow-history.jsonl'
        if not log.is_file():continue
        text=log.read_text(errors='replace')
        if 'Traceback'not in text and 'AssertionError:'not in text:continue
        reason=next((q.split('AssertionError: ',1)[-1].split(' {')[0].split(': {')[0].strip(':')for q in reversed(text.splitlines())if q.startswith('AssertionError: ')),None)
        if not reason:reason='other guest error'
        if not re.fullmatch(r"[\w ,./+'()\-]{1,148}",reason):reason='see test log'
        hist=lines(status);events=lines(flow)
        last=hist[-1]if hist else None
        if not last:uncertain.append(name);continue
        context=[x for x in hist if x['observed_monotonic']>=last['observed_monotonic']-91]
        starts=[(b['observed_monotonic']-a['observed_monotonic'],a,b)for a,b in zip(context,context[1:])]
        biggest,first,h=max(starts,key=lambda x:x[0],default=(0,last,last))
        phase=brief(last);begin=brief(first);after=brief(h)
        losses=[x for x in events if x.get('event')=='error' and x.get('uptime',0)>last['observed_monotonic']-1]
        at=h['status'].get('sampled_at',0)if biggest>2.3 else last['status'].get('sampled_at',0)
        if losses:at=max(x['wall']for x in losses)
        if not at:at=end
        spans[rid]=at+1
        group=dd/'process-group.json'
        held=read(group)['remaining_members']if group.is_file()else []
        item=dict(job=name,run=rid,firmware=fw,profile=client,mode=mode,checked=sum(l.startswith('PASS ')for l in text.splitlines()),failed_check=reason,started_utc=utc(row['start']),end_epoch=end,largest_interval_s=round(biggest,4),interval_from_utc=utc(first['status'].get('sampled_at',0)),interval_until_utc=utc(h['status'].get('sampled_at',0)),before=begin[1],after=after[1],before_stable_s=begin[3],after_stable_s=after[3],last_phase=phase[2],last_stable_s=phase[3],last_policy=phase[1],late_flow_errors=' '.join(x['name']for x in losses),test_owned_left=sum(bool(x.get('test_owned'))for x in held),other_processes_left=sum(not x.get('test_owned')for x in held),successful_repeats=[],manifest_sha256=sha(mf),test_sha256=sha(log),status_sha256=sha(status)if status.is_file()else None)
        records.append(item)
    if name not in {x['job']for x in records}:missing.append(name)
if spans:
    proof=metrics(w,spans)
    for r in records:
        ss=proof.get(r['run'],[])
        r['successful_repeats']=' '.join(r['successful_repeats'])
        r['nearby_max_cpu_percent']=max([x['cpu']for x in ss],default=None)
        r['nearby_max_cpu_pressure_percent']=max([x['host_pressure']for x in ss],default=None)
        if not r['successful_repeats']:print(r['job'],r['firmware'],r['profile'],r['mode'],r['largest_interval_s'],r['last_stable_s'],r['late_flow_errors'],r['nearby_max_cpu_pressure_percent'],r['failed_check'][:43])
    table('client-pair-reviews',records)
print('reviewed modes',len(records),'verified replacements',sum(bool(x['successful_repeats'])for x in records),'manual',missing,uncertain)
if not os.getenv('INTERIM'):
    assert not missing and not uncertain and all(r['successful_repeats']for r in records)
