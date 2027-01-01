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

assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')
source=w/'opt/bootTrace28'
prev='im24-cold_prepare-pwx-public-sample-346f70'
assert sha(source/'verified.raw')==(source/'verified-sha256').read_text().split()[0]
probes=[];interim=False
def loglist(f):return list(map(json.loads,f.read_text().splitlines()))
def clock(r):
 events=[json.loads(l) for l in r['events'].splitlines()]
 guard=min(v['uptime']for v in events if v['guard_table'])
 lan=min(v['uptime']for v in events if v['lan_addresses']and any(a.get('scope')=='global' and a.get('family')in ('inet','inet6')for dev in json.loads(v['lan_addresses'])for a in dev.get('addr_info',[])))
 return guard,lan

for p in sorted((o/'observations').glob('im24-startCadence-*/manifest.json')):
 m=read(p);d=p.parent/'evidence';e=d/'pg-early-boot';finished(m)
 f=d/'postboot/complete.json'
 assert m.get('test_rc')==0
 a=read(f);r=a['cold']
 dense=True;filename='early-cadence.py';disk='verified'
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

assert len(probes)==6
assert all('udp4'in v['recovery_payload_matches']and 'udp6'in v['recovery_payload_matches']for v in probes)
table('cold-capture',probes)
roll=dict(firmware='im24',runs=len(probes),source='b28b934d1fc9ee6907a03d6982c3df863ac42feac6f7117ebf7cf6318f764526',identified_early_udp=sum(v['tracked_udp4']+v['additional_udp4']+v['tracked_udp6']for v in probes),early_receiver_arrivals=0,early_replies=0,matching_probe_payloads=0,capture_drops=0,after_recovery_checks=len(probes),replay_disk=sha(source/'verified.raw'))
save('cold-capture',roll);print(roll)
