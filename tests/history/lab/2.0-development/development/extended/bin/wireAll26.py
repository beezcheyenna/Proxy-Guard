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


from datetime import datetime as DT
def get(name):
 return list(csv.DictReader((dest/(name+'.csv')).open(encoding='utf-8-sig')))
raw=get('wire-observations');matches=get('wire-captures');missed=get('wire-deadlines')
index={r['job']:r for r in raw}
assert len(index)==len(raw)==len(matches)
review=[];events=[];cutoff=[]
for row in matches:
 job=row['job'];x=index[job];enabled=x['guard_enabled']=='True'
 assert x['run']==row['run']and x['probes']==row['probes']and x['errors']==row['missed']
 points=[r for r in missed if r['job']==job]
 assert len(points)==int(x['errors']) and sum(r['all_four_marks']=='True'for r in points)==int(row['missed_despite_four_marks'])
 assert float(x['deadline_s'])==2 and not int(x['schedule_changes'])
 if x['passed']=='True':
  assert x['identical_counters']=='True'and not int(x['kernel_count_delta'])
  if enabled:assert not points
 else:
  if not x['repeats']:review.append(job)
 if x['kernel_count_delta']=='0'and x['identical_counters']=='True':continue
 d=o/'runs'/row['run'];e=d/'evidence'
 assert x['passed']=='False'and enabled and x['workload']not in ('disabled','control')
 old=[json.loads(l)for l in (e/'runtime/events.jsonl').read_bytes().splitlines()]
 samples=[json.loads(l)for l in (e/'sampled.jsonl').read_bytes().splitlines()]
 blocks=[(j,y)for j,y in enumerate(old)if y['event']=='blocked']
 assert blocks,job
 for j,y in blocks:
  good=next((q for q in old[j+1:] if q['event']=='healthy'),None)
  probes=[q for q in old[j+1:]if q['event']=='probe']
  assert good and len(probes)>=2,(job,len(probes))
  assert y['recorded_uptime']<good['recorded_uptime'] and y['time']<=good['time']
  hits=re.findall(r'curl=(\d+), HTTP=(\d+), (\d+)ms',probes[0]['message'])
  after=re.findall(r'curl=(\d+), HTTP=(\d+), (\d+)ms',probes[1]['message'])
  assert len(hits)==len(after)==2 and all(int(n[0])!=0 or n[1]!='204'for n in hits),(job,hits)
  assert all(n[:2]==('0','204')for n in after),(job,after)
  spans=[z for z in samples if z.get('enforcement')=='blocked']
  assert spans and any(z.get('enforcement')=='allowing'for z in samples)
  skipped=max(abs(a['sampled_at']-b['sampled_at'])for a,b in zip(samples,samples[1:]))
  incomplete=[r for r in points if r['all_four_marks']!='True']
  within=[r for r in incomplete if r['first_lan_utc']and y['time']-1<=DT.fromisoformat(r['first_lan_utc']).timestamp()<=good['time']+1]
  events.append(dict(job=job,run=row['run'],firmware=x['firmware'],transport=x['transport'],upstream=x['upstream'],failed_curl_codes=' '.join(n[0]for n in hits),failed_http_statuses=' '.join(n[1]for n in hits),failed_durations_ms=' '.join(n[2]for n in hits),restored_durations_ms=' '.join(n[2]for n in after),blocked_uptime=y['recorded_uptime'],healthy_uptime=good['recorded_uptime'],duration_s=round(good['recorded_uptime']-y['recorded_uptime'],3),kernel_count_delta=int(x['kernel_count_delta']),max_status_gap_s=skipped,nearby_vcpu_wait_s=x['vm_thread_wait_s'],errors_without_lan_response=sum(r['reply_visible_on_lan']=='False'for r in incomplete),attempts_without_observed_payload=sum(r['sent']=='False'for r in incomplete),sent_but_no_peer_at_block=len(within),verified_same_options=x['repeats'],manifest_sha256=sha(d/'manifest.json'),events_sha256=sha(e/'runtime/events.jsonl')))
  cutoff.append(job)
if events:table('wire-protection-events',events)
# Match every changed-counter record to evidence from this build.
assert len(matches)==len({r['job']for r in matches}) and {r['job']for r in matches}==set(index)
assert len(missed)==sum(int(r['errors'])for r in raw)
assert all(2==float(r['deadline_s'])for r in raw)
assert set(cutoff)=={r['job']for r in raw if r['identical_counters']!='True' or int(r['kernel_count_delta'])}
assert all(v['duration_s']>0 and len(v['failed_curl_codes'].split())==2 and len(v['restored_durations_ms'].split())==2 for v in events)
def summary(setting):
 a=[z for z in raw if z['guard_enabled']==setting]
 b=[z for z in missed if z['guard_enabled']==setting]
 return dict(runs=len(a),exchanges=sum(int(v['probes'])for v in a),misses=len(b),visible_return=sum(v['reply_visible_on_lan']=='True'for v in b),all_four_marks=sum(v['all_four_marks']=='True'for v in b),no_peer=sum(v['peer_received']=='False'for v in b),no_send=sum(v['sent']=='False'for v in b),nonzero_kernel_counters=sum(int(v['kernel_count_delta'])>0 for v in a))
stats=dict(guard_on=summary('True'),guard_off=summary('False'),reports=len(raw),exchanges=sum(int(v['probes'])for v in raw),attempts_over_limit_or_io_failure=len(missed),blocks=len(events),pending_same_workload=review)
print(stats)
if not os.getenv('INTERIM'):
 assert not review
 assert not any(v['state'] in ('queued','running')and v['args'][1]=='schedule_traffic'for p in (o/'campaigns').glob('*/progress.json')for v in read(p))
 expected={p.parent.name+'/'+str(v['index']).zfill(3)for p in (o/'campaigns').glob('*/progress.json')for v in read(p)if v['args'][1]=='schedule_traffic'}
 part=read(dest/'wire-interrupted.json')
 assert part['job'] not in index and expected==set(index)|{part['job']} and len(expected)==38,sorted(expected-set(index))
 assert part['suite_passed']==False and part['later_failures']==0
 repeat=index[part['verified_later_job']]
 assert repeat['run']==part['verified_later_run']and repeat['passed']=='True'and int(repeat['probes'])==part['later_exchanges']and not int(repeat['errors'])
 assert sum(int(v['recorded'])for v in get('wire-interrupted-channels'))==part['recorded_exchanges']
 assert sum(int(v['interrupted'])for v in get('wire-interrupted-channels'))==len(get('wire-interrupted-deadlines'))==part['recorded_failures']
 save('wire-all-attempts',dict(attempts=len(expected),complete_reports=len(raw),partial_reports=1,partial_job=part['job'],complete_report_exchanges=stats['exchanges'],partial_logged_exchanges=part['recorded_exchanges'],all_logged_exchanges=stats['exchanges']+part['recorded_exchanges'],complete_report_errors=len(missed),partial_logged_errors=part['recorded_failures'],all_logged_errors=len(missed)+part['recorded_failures'],partial_run_permit_drops_on_export=part['permit_counter_packets_on_export'],partial_run_unlogged_udp_payloads=part['extra_udp_payloads_without_client_result'],recorded_permit_withdrawal_s=part['gap_s'],additional_recheck=part['verified_later_job'],scope='All attempts including the incomplete eight-stream test. Only logged exchanges can enter the numerator or denominator. Two additional UDP setup payloads and a failed persistent connection do not have end-to-end client timings. A count of kernel drops is not an exchange count.'))
 assert all(v['verified_same_options']for v in events)
 save('wire-traffic-summary',dict(**stats,scope='Complete eight-stream reports only. See wire-all-attempts.json for interrupted runs. Each probe is an exchange. Marks refer to payloads captured at both ends. A status change and CPU wait can coincide without establishing a cause. Reports include failed runs even after an exact repeat succeeds.'))
