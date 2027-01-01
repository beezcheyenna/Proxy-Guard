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

from traffic_trace import readcap
root=o/'campaigns'
def key(name):
 return name['firmware'],name['transport'],name['workload'],name['pace'],name['upstream'],name['guard_enabled']
def lines(p):return [json.loads(l) for l in p.read_bytes().splitlines()]if p.exists()else []
records=[];windows={};pending=[];modes=[]
for p in root.glob('*/progress.json'):
 for r in read(p):
    if r['state']in ('passed','review') and r['args'][1]=='schedule_traffic':
        modes.append((r['end'],p.parent.name+'/'+str(r['index']).zfill(3),r))
for _,job,r in sorted(modes):
    ref=r['ref'];d=o/'runs'/str(ref);mf=d/'manifest.json';e=d/'evidence'
    f=e/'traffic-comparison.json'
    if not f.exists():pending.append(job);continue
    m=read(mf);a=read(f);b=a['before']['counters'];c=a['after']['counters'];samples=lines(e/'sampled.jsonl')
    assert m['id']==ref and m['stopped'] and m['powered_off']and m['status']==0 and m['kvm']['enabled']and not m.get('export_error'),job
    assert len(a['streams'])==8 and {s['label']+'-'+s['type']for s in a['streams']}=={f'{k}-{j}-{t}' for k in '46'for j in ['udp','tcp']for t in ['new','existing']}
    errors=[];counts=0;err4=0;tcp=0;new=0;latest=0;peak=0
    stamps=[];caps=readcap(e/'lan-wire.pcap')
    for s in a['streams']:
        f1=e/(s['label']+'-'+s['type']+'.jsonl')
        l=lines(f1);bad=[z for z in l if z.get('error')]
        assert len(l)==s['samples'] and len(bad)==s['failures'],(job,s['label'])
        counts+=len(l);errors.extend(bad)
        tcp+=len(bad)if s['label'].endswith('tcp')else 0
        new+=len(bad)if s['type']=='new'else 0
        peak=max(peak,*[z['ms']for z in l])
        if s['label'].endswith('udp')and s['type']=='new':
            for z in l:
                wire=caps[int(s['label'][0]),z['seq']]
                if wire and not z['error'] and z['ms']<70:stamps.append(wire[0][0]-z['up'])
    assert len(stamps)>60,(job,len(stamps))
    off=statistics.median(stamps)
    t=off+max([z['up']+z['ms']/1000 for z in errors],default=0)if errors else 0
    start=off+min([z['up'] for z in errors],default=0)if errors else 0
    if t:windows[ref]=t
    delta=sum(k['packets']for k in c)-sum(k['packets']for k in b)
    passed=r['state']=='passed'
    status=collections.Counter(v.get('enforcement','-')for v in samples)
    assert bool(a['plugin_disabled'])==(m['workload'] in ('control','disabled')),job
    if a['plugin_disabled']:
        assert not b and not c and not a['nft_monitor']['permit_mentions'] and status['off']==len(samples),job
        for name in ('before','after'):
            assert not any(s.get('table',{}).get('name')=='proxy_guard'for s in read(e/('nft-'+name+'.json')))
    else:
        assert b and c and a['nft_monitor']['permit_mentions']>0 and a['before']['interval']==a['after']['interval'],job
    if passed:
        assert (not errors or a['plugin_disabled']) and m['ok'] and not r['rc'] and m['test_rc']==0 and b==c and not a['nft_monitor']['interval_mentions'],job
    row=dict(job=job,run=ref,firmware=m['fw'],transport=m.get('transport','socks'),workload=m.get('workload',''),pace=m.get('pace',1),upstream=m.get('server','xray'),guard_enabled=not a['plugin_disabled'],separate_cpu_mask=m.get('trial_host_mask')==[14,15],passed=passed,all_traffic_in_time=not errors,sampled_off=status['off'],probes=counts,errors=len(errors),deadline_s=a['reply_deadline_seconds'],deadline_errors=sum(z['error']=='deadline'for z in errors),tcp_fail=tcp,udp_fail=len(errors)-tcp,new_fail=new,existing_fail=len(errors)-new,peak_ms=round(peak,3),kernel_count_delta=delta,identical_counters=b==c,schedule_changes=a['nft_monitor']['interval_mentions'],sampled=len(samples),sampled_allowing=status['allowing'],nearby_start_utc=date(start)if start else '',nearby_end_utc=date(t)if t else '',max_cpu_percent=None,max_cpu_pressure_percent=None,vm_thread_wait_s=None,data_sha256=sha(f),manifest_sha256=sha(mf),start_epoch=r['start'],end_epoch=r['end'],repeats=[])
    if passed:
        for earlier in records:
            if not errors and not earlier['passed'] and key(row)==key(earlier) and row['start_epoch']>=earlier['end_epoch']:
                earlier['repeats'].append(job)
    records.append(row)
if windows:
    meta=metrics(w,windows)
    for r in records:
        if r['run']not in meta:continue
        q=meta[r['run']]
        assert q,r['job']
        r.update(max_cpu_percent=max(x['cpu']for x in q),max_cpu_pressure_percent=max(x['host_pressure']for x in q),vm_thread_wait_s=round(sum(x['wait']for x in q),3))
for r in records:
    r['repeats']=' '.join(r['repeats'])
    if not r['passed']and not r['repeats']:print('Check',r['job'],r['workload'],r['errors'],r['kernel_count_delta'],r['sampled'],r['sampled_allowing'],r['nearby_end_utc'],r['max_cpu_pressure_percent'])
if records:table('wire-observations',records)
print('checked',len(records),'passed',sum(r['passed']for r in records),'unavailable',pending)
for k,rs in itertools.groupby(sorted(records,key=key),key=key):
    rs=list(rs)
    print(k,len(rs),sum(r['errors']for r in rs),'deadline',sum(r['deadline_errors']for r in rs),'matched',sum((not r['passed']) and bool(r['repeats']) for r in rs))
if not os.getenv('INTERIM'):
    part=read(dest/'wire-interrupted.json')
    assert pending==[part['job']] and not part['suite_passed'] and part['recorded_exchanges']==3144 and part['recorded_failures']==8,pending
    assert len(modes)==len(records)+len(pending)==38
    repeated=[s for s in records if s['job']==part['verified_later_job']]
    assert len(repeated)==1 and repeated[0]['passed'] and repeated[0]['probes']==part['later_exchanges'] and repeated[0]['errors']==0
    assert all((x['passed']and (not x['guard_enabled']or not x['errors'])) or x['repeats']for x in records)
    assert all(x['identical_counters']and not x['kernel_count_delta']and not x['schedule_changes'] for x in records)
    save('wire-observation-scope',dict(complete_reports_only=True,other_attempt='See wire-interrupted.json for an interrupted run and its separate loss counts.',timing='The guest timestamp at send plus the total elapsed time defines the end of the exchange. Guest time is aligned using the median offset of matched LAN datagrams. Host samples use a 21-second window around each final late exchange. Pressure calculations require intervals from 0.75 to 1.25 s with both reads at most 250 ms. Overlap with pressure cannot prove cause. Disabled jobs can finish successfully as observations even if the wire misses the deadline.',retries='Same firmware, protocol, endpoint, rate, test condition and time limit. Initial runs remain in the table even after a passing repeat.',runs=len(records),sampled_exchanges=sum(x['probes']for x in records)))
