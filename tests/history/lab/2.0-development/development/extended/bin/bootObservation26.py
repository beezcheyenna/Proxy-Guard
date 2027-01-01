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

interim=os.getenv('INTERIM')=='1'
checks={r['run']:r for r in sheet('cold-boot')}
assert len(checks)==12
initial='im24-cold_boot-pwx-public-sample-745dae'
prev='im24-cold_prepare-pwx-public-sample-346f70'
original='280ebcd7d856cb49e9edfbd0b8c6ec22cdb962d02abd57871e84b136b211d4ab'
base=read(o/'runs'/initial/'manifest.json')
assert base['prior']==prev and base['prior_sha']==original
source=w/'opt/bootTrace26'
assert sha(source/'early.before')==sha(w/'src/tests/native_early_boot.py')
tracked={k:read(o/'campaigns'/k/'progress.json')for k in ('cold','bootWitness26a')}
archive=[];probes=[];later=[];unready=[]
def loglist(f):return list(map(json.loads,f.read_text().splitlines()))
def clock(r):
 events=[json.loads(l) for l in r['events'].splitlines()]
 guard=min(v['uptime']for v in events if v['guard_table'])
 lan=min(v['uptime']for v in events if v['lan_addresses']and any(a.get('scope')=='global' and a.get('family')in ('inet','inet6')for dev in json.loads(v['lan_addresses'])for a in dev.get('addr_info',[])))
 return guard,lan
for job,rows in tracked.items():
 for r in rows:
  tag=r['ref'];d=o/'runs'/tag;f=d/'evidence/postboot/complete.json'
  v=read(f);s=v['cold'];m=read(d/'manifest.json')
  assert m['ok']==v['ok']==(tag in checks)
  assert m['powered_off'] and m['stopped'] and m['status']==0
  g,l=clock(s)
  record=dict(job=job+'/%03d'%r['index'],run=tag,firmware=m['fw'],mode=m['mode'],result=r['state'],included_in_verified_cases=tag in checks,
   original_preparation=m['prior'],guard_seen_uptime=g,global_lan_address_seen_uptime=l,total_attempts=sum(k['attempts']for k in s['pump'].values()),
   early_replies=sum(x['responses']for x in s['pump'].values()),**s['arrivals'],sha256=sha(f),manifest_sha256=sha(d/'manifest.json'))
  archive.append(record)
  assert g<l and record['early_replies']==0
  if tag==initial:
   assert s['arrivals']==dict(udp4=1,udp6=0,tcp4=0,tcp6=0)
   assert not v['ok']and 'zero IPv4/IPv6 TCP/UDP arrivals' in v['error']
  else:
   assert v['ok']and not any(s['arrivals'].values())
assert len(archive)==13
table('cold-all-attempts',archive)
for p in sorted((o/'observations').glob('im24-start*/manifest.json')):
 d=p.parent/'evidence';e=d/'pg-early-boot';m=read(p)
 f=d/'postboot/complete.json'
 if not m.get('stopped') or not f.exists():
  unready.append(p.parent.name);continue
 a=read(f);r=a.get('cold')
 if not r:unready.append(p.parent.name);continue
 dense=m['role'].startswith('startCadence')
 filename='early-cadence.py' if dense else 'early-test.py'
 disk='dense'if dense else 'traced'
 assert m['prior']==prev and m['fixture_sha']==sha(source/filename)
 assert m['prior_sha']==(source/(disk+'-sha256')).read_text().split()[0]
 assert m['command'][m['command'].index('-nic')+1]=='none' and m['kvm']['enabled']
 assert a['checks'][0]=='cold boot uses the exact installed candidate payload'
 launched=float((e/'capture-ready').read_text())
 received=loglist(e/'received.jsonl')
 end=read(e/'pgwan-capture.json') if (e/'pgwan-capture.json').exists()else {}
 start_cutoff=float((e/'cutoff-before').read_text())if dense else min((v['started_uptime']for v in a['status_polls']),default=0)
 end_cutoff=float((e/'cutoff-after').read_text())if dense else start_cutoff
 sent={};n4=0;n6=0;extra=0;echos=0;digests={}
 for line in ['udp4-sent','udp6-sent']+(['cadence']if dense else []):
  src=e/(line+'.jsonl');digests[line]=sha(src)
  if line=='cadence':
   sm=read(e/'cadence-final.json')
   assert sm['finished']<start_cutoff
  for entry in loglist(src):
   t0,t1,idx,port,stamp=entry[:5]
   if not stamp:continue
   assert stamp not in sent and len(stamp)==64
   assert launched<t0<=t1<start_cutoff
   sent[stamp]=(line,t0,t1,port)
   if line=='cadence':extra+=1;echos+=int(entry[5])
   elif line=='udp4-sent':n4+=1
   else:n6+=1
 assert n4<=r['pump']['udp4']['attempts'] and n6<=r['pump']['udp6']['attempts']
 both=sum(1 for p0 in received if p0[2]==0 and p0[10]in sent)
 during=[p0 for p0 in received if p0[2]==0 and p0[0]<start_cutoff]
 positive=[]
 for action in a['sensitive_wire_attempts']:
  for k,obs in action['wire_detail'].items():
   if k.startswith('udp')and obs.get('ok')and 'nonce'in obs:
    h=hashlib.sha256(obs['nonce'].encode()).hexdigest()
    if any(x[2]==0 and x[10]==h and x[0]>end_cutoff for x in received):positive.append(k)
 g,l=clock(r)
 status=bool(a['ok']and m['ok']and m['powered_off']and m['status']==0)
 trial=dict(run=p.parent.name,mode='additional_50hz'if dense else 'original_rate',full_acceptance=status,
  guard_seen=g,global_lan_address_seen=l,record_started=launched,cutoff_before=start_cutoff,cutoff_after=end_cutoff,
  **r['arrivals'],early_replies=sum(x['responses']for x in r['pump'].values())+echos,
  tracked_udp4=n4,tracked_udp6=n6,additional_udp4=extra,matched_test_payloads_before_release=both,
  ingress_captured_before_release=len(during),capture_stats=end.get('stats',[None,None])[0],capture_drops=end.get('stats',[None,None])[1],
  recovery_payload_matches=' '.join(sorted(set(positive))),receiver_log_sha256=sha(e/'received.jsonl'),udp4_sha256=digests['udp4-sent'],udp6_sha256=digests['udp6-sent'],cadence_sha256=digests.get('cadence',''),
  manifest_sha256=sha(p),result_sha256=sha(f),test_fixture_sha256=m['fixture_sha'])
 probes.append(trial)
 if not interim:
  assert trial['capture_drops']==0 and g<l and end['ended']>end_cutoff
  assert status and not any(r['arrivals'].values())and both==len(during)==trial['early_replies']==0
  assert extra>3000 if dense else extra==0
print('preliminary counts',len(archive),len(probes),len(unready))
if probes:
 table('cold-packet-matches',probes)
 for k in ('original_rate','additional_50hz'):
  rows=[v for v in probes if v['mode']==k]
  print(k,len(rows),sum(r['full_acceptance']for r in rows),'sum sent',sum(r['tracked_udp4']+r['additional_udp4']for r in rows),'same payload',sum(r['matched_test_payloads_before_release']for r in rows),'positive controls',dict(collections.Counter(r['recovery_payload_matches']for r in rows)))
if not interim:
 assert not unready and len(probes)>=13
 assert sum(r['mode']=='original_rate'for r in probes)>=5 and sum(r['mode']=='additional_50hz' for r in probes)>=8
 assert all(any('udp4'in row['recovery_payload_matches']for row in probes if row['mode']==kind)for kind in ('original_rate','additional_50hz'))
 save('cold-packet-summary',dict(all_standard_attempts=len(archive),selected_cases=len(checks),early_ipv4_udp_counter_in_all_standard_attempts=1,early_replies_in_standard_attempts=0,unattributed_counter_run=initial,original_image_digest=original,independent_replay_images=len({v['test_fixture_sha256']for v in probes}),replayed_boots=len(probes),ip4_packets_with_id=sum(r['tracked_udp4']+r['additional_udp4']for r in probes),ip6_packets_with_id=sum(r['tracked_udp6']for r in probes),receiver_matches_during_outage=0,positive_udp4_controls=sum('udp4'in r['recovery_payload_matches']for r in probes),scope='The cold-boot summary uses only one successful test per firmware and mode. All standard attempts appear separately. One UDPv4 receiver count in the original attempt has no retained sender identifier or packet capture. No attribution can be made from its counter alone. Replays start from a derived copy of that guest with observation changes only. No replay can reconstruct the unidentified original packet or prove that it was unrelated to protected traffic.'))
