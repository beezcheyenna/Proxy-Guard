if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import sys
assert w.name=='verified17'
group='extended'
assert group in ['samplerTrial','endurance','extended','shortPackets','longPair']
def verified_steady_attempts():
 mapping={"extended":["ow24","ow25","im24","im25","is24","is25"]}
 for fi in sorted((o/'campaigns').glob('extendedRepeat26*/progress.json')):
  rep=read(fi)
  assert rep and all(r['args'][0]in mapping['extended']for r in rep)
  assert len({r['args'][0]for r in rep})==len(rep)
  mapping[fi.parent.name]=[r['args'][0]for r in rep]
 selected={};initial={};seen=set()
 for name,expected in mapping.items():
  entries=read(o/'campaigns'/name/'progress.json')
  assert [r['args'][0] for r in entries]==expected
  for r in entries:
   fw=r['args'][0];job=name+'/'+str(r['index']).zfill(3)
   assert r['args']==[fw,'steady_state','pwx'] and r['state']in ('review','passed')
   base=o/'runs'/r['ref'];m=read(base/'manifest.json')
   assert m['id']==r['ref'] and m['id']not in seen and m['fw']==fw and m['kvm']['enabled'] and m['stopped'] and m['status']==0
   assert m['tester_sha256']==sha(w/'opt/proto/extendedState14.py') and m['duration_seconds']==21600
   assert (r['state']=='passed')==m['ok'] and m['ok']==(r['rc']==0)
   if name!='extended':
    assert fw in initial and m['start']>initial[fw] and fw not in selected
   seen.add(m['id'])
   if m['ok']:
    assert fw not in selected and m['powered_off']
    selected[fw]=dict(**r,job=job)
   else:
    assert fw not in selected
    initial[fw]=m['end']
 assert set(selected)==set(mapping['extended'])
 for fw,t in initial.items():assert read(o/'runs'/selected[fw]['ref']/'manifest.json')['start']>t
 return list(selected.values())
def completed_long(group):
 entries=verified_steady_attempts() if group=='extended'else read(o/'campaigns'/group/'progress.json')
 expected={'samplerTrial':['is25','ow24'],'shortPackets':['ow24','ow25'],'longPair':['ow24','ow25']}.get(group,'im24 im25 is24 is25 ow24 ow25'.split())
 assert sorted(r['args'][0]for r in entries)==expected
 for v in entries:
  name=v['job']if group=='extended'else group+'/'+str(v['index']).zfill(3)
  assert v['state']=='passed' and v['rc']==0,name
  d=o/'runs'/v['ref']
  m=read(d/'manifest.json')
  assert m['fw']==v['args'][0] and m['id']==v['ref'] and m['ok']and m['stopped']and m['powered_off'] and m['status']==0 and m['kvm']['enabled']
  assert not any(m.get(k) for k in ['error','export_error','capture_error','end_error'])
  assert m['test']=='steady_state'
  yield dict(job=name),d/'evidence',m
import statistics,math
def p95(items):return round(sorted(items)[math.ceil(len(items)*.95)-1],3)
def median(items):return round(statistics.median(items),2)
def parse(r,d,m,long):
 d=d/'steady'
 length=m['duration_seconds'] if long else 1200
 assert (group!='extended' or (21600<=length<=28800 and length%15==0)) and (group!='endurance' or length==7200)and(group!='samplerTrial' or length==300)
 if long:
  assert m['duration_seconds']==length and m['tester_sha256']==sha(w/'opt/proto'/('endurance11.py' if group=='endurance' else 'extended14.py' if group=='samplerTrial' else 'extendedState14.py'))
 assert m['server']=='sing-box' and m['combo']=='pwx' and m['mode']=='public'
 code=read(d/'complete.json')
 assert code['ok'] and code['original_configuration_restored'] and code['duration_seconds']==length
 assert not code.get('cleanup_error') and len(code['checks'])>=14
 data=read(d/'samples.json')
 if long:assert [json.loads(b) for b in (d/'observations.jsonl').read_bytes().splitlines()]==data
 assert len(data)==code['samples']>=length//15 and data[-1]['elapsed']>=length-17
 ages=[x['elapsed']for x in data]
 assert ages[0]<5 and all(0<t-s<25 for s,t in zip(ages,ages[1:]))
 labels={'tcp4','udp4','tcp6','udp6'}
 assert all(set(x['wire'])==labels and set(x['wire_detail'])==labels for x in data)
 roles=['daemon','supervisor','fast_watch','heartbeat_watch']
 ranges={}
 for role in roles:
  samples=[i['processes'][role]for i in data]
  assert len({(x['pid'],x['started'])for x in samples})==1
  fs=[x['fds']for x in samples]
  assert max(fs)-min(fs)<=32
  ranges[role+'_fd_min']=min(fs);ranges[role+'_fd_max']=max(fs)
 rss=[];lat=[];ann=[];heartbeat_ok=0;late=[];non_live=[]
 for pos,x in enumerate(data):
  st=x['status'];time_elapsed=x['elapsed'];supervision=x['supervision']
  assert supervision['restart_count']==0
  if st.get('enforcement')!='allowing':
   non_live.append(pos)
   assert st['enforcement']=='unverified' and x['live_checks'][-1]['enforcement']=='allowing'
  hb=st.get('heartbeat')or{}
  if hb.get('last_ok') is True and hb.get('allowed'):heartbeat_ok+=1
  a=supervision.get('resources',{})
  value=a.get('rss_kib')
  if value:rss.append(value)
  points={}
  for channel in sorted(labels):
   v=x['wire_detail'][channel]
   assert x['wire'][channel] and v['ok'] and v['sent']<=v['finished']
   assert v['source'][0]==('10.77.0.2'if channel.endswith('4')else'fd77:88::2')
   t=round((v['finished']-v['started'])*1000,3);lat.append(t)
   if t>750:late.append(pos)
   points[channel+'_ms']=t
  ann.append(dict(job=r['job'],elapsed_s=round(time_elapsed,3),enforcement=st.get('enforcement'),verified=True,steady_wire_pass=4,rss_sum_KiB=value,log_bytes=sum(x['logs'].values()),**points))
 assert len(rss)>=len(data)*.8
 tail=median(rss[-20:]);start=median(rss[:20])
 row=dict(job=r['job'],firmware=m['fw'],hours=round(length/3600,2),duration_s=length,samples=len(data),requests=len(lat),timeouts=0,process_changes=0,config_preserved=True,restored=True,heartbeat_up_samples=heartbeat_ok,display_live_rechecks=len(non_live),p95_ms=p95(lat),maximum_ms=max(lat),over_750ms=len(late),available_rss_samples=len(rss),first_5min_rss_kib=start,final_5min_rss_kib=tail,interval_rss_delta=round(tail-start,2),peak_rss_kib=max(rss),max_log_bytes=max(u['log_bytes']for u in ann),result_sha256=sha(d/'complete.json'),samples_sha256=sha(d/'samples.json'),**ranges)
 return row,ann
rows=[];details=[];telemetry=[];streams=[];leases=[]
for r,d,m in completed_long(group):
 row,points=parse(r,d,m,group in ('endurance','extended','samplerTrial'))
 print(row['job'],row['firmware'],row['samples'],row['p95_ms'],row['maximum_ms'],row['interval_rss_delta'])
 assert row['samples']==row['duration_s']//15 and row['requests']==row['samples']*4
 rows.append(row);details.extend(points)
 if group=='shortPackets':
  assert m['capture-setup_rc']==m['packet-tools_rc']==0 and m['pcap_mode']
 if group in ('samplerTrial','extended'):
  raw=read(d/'steady/complete.json')['passive']
  readings=d/'steady/passive.jsonl'
  assert raw['completed'] and not raw.get('error') and raw['samples']>=row['duration_s']*1.8
  assert len(m['cpu_pool'])==4
  lines=[json.loads(line) for line in readings.read_bytes().splitlines()]
  assert len(lines)==raw['samples']and all(len(x)==(7 if group=='samplerTrial'else 10) for x in lines)
  assert lines[-1][0]-lines[0][0]>=row['duration_s']-4 and all(a[0]<b[0]for a,b in zip(lines,lines[1:]))
  bins={}
  for x in lines:
   pos=int((x[0]-lines[0][0])//60)
   state=x[2];superv=x[3]
   item=bins.setdefault(pos,[0,0,0,0,0,0])
   item[0]+=1
   if any(y is None for y in x[2:]):item[1]+=1
   if state and state[2]:item[2]+=1
   if state and state[5]:item[3]+=1
   if superv and superv[2]:item[4]+=1
   if superv and superv[1]!='healthy':item[5]+=1
  for n,v in sorted(bins.items()):
   streams.append(dict(job=r['job'],firmware=m['fw'],minute=n,samples=v[0],any_file_unavailable=v[1],reported_blocked=v[2],probe_waiting=v[3],reported_restart=v[4],not_healthy=v[5]))
  telemetry.append(dict(job=r['job'],firmware=m['fw'],initial_pool=' '.join(map(str,m['cpu_pool'])),samples=raw['samples'],duration_s=row['duration_s'],max_read_ms=raw['max_read_ms'],max_gap_s=raw['max_gap_s'],gaps_over_750ms=raw['late_intervals'],gaps_over_2s=raw['long_intervals'],reported_blocked=sum(a[2]for a in bins.values()),supervisor_other=sum(a[5]for a in bins.values()),missing_files=sum(raw['misses'].values()),restart_reads=sum(a[4]for a in bins.values()),watch_sha256=m['tester_sha256'],observations_sha256=sha(readings)))
  print(telemetry[-1]['samples'],telemetry[-1]['reported_blocked'],telemetry[-1]['supervisor_other'],telemetry[-1]['missing_files'],telemetry[-1]['restart_reads'])
  if group=='extended':
   assert list(raw['fields'])[-3:]==['fast','heartbeat','firewall']
   byminute={}
   for x in lines:
    fast,hb,fw=x[-3:];bucket=int((x[0]-lines[0][0])//60)
    span=byminute.setdefault(bucket,dict(job=r['job'],firmware=m['fw'],minute=bucket,readings=0,fast_seen=0,heartbeat_seen=0,firewall_seen=0,held=0,gate_busy=0,gate_unready=0,fast_stale=0,explicit_revocation=0,heartbeat_denied=0,heartbeat_failed=0,max_lease_write_ms=0,max_lease_wait_ms=0))
    span['readings']+=1
    if fast:
     span['fast_seen']+=1;span['held']+=int(fast[2] is True);span['gate_busy']+=int(fast[4] is True)
     span['gate_unready']+=int(fast[3] is False);span['fast_stale']+=int(fast[8] is True)
     span['explicit_revocation']+=int(fast[13] is True)
     span['max_lease_write_ms']=max(span['max_lease_write_ms'],fast[10] or 0)
     span['max_lease_wait_ms']=max(span['max_lease_wait_ms'],fast[11] or 0)
    if hb:
     span['heartbeat_seen']+=1;span['heartbeat_denied']+=int(hb[2] is False);span['heartbeat_failed']+=int(hb[3] is False)
    if fw:span['firewall_seen']+=1
   assert all(sum(v[k] for v in byminute.values())>=.95*len(lines) for k in ('fast_seen','heartbeat_seen','firewall_seen'))
   leases.extend(byminute.values())
  del lines
suffix={'samplerTrial':'sampler','longPair':'steady-control','endurance':'endurance','shortPackets':'short-capture','extended':'extended'}[group]
table(suffix,rows)
if leases:table('extended-leases',leases)
if group!='extended':table(suffix+'-window',details)
if telemetry:table(suffix+'-telemetry',telemetry);table(suffix+'-minutes',streams)
import collections,re,struct
def extract(path,offset=0):
 result=collections.defaultdict(list)
 raw=path.read_bytes()
 assert raw[:4] in [b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4']
 fmt='<'if raw[:4]==b'\xd4\xc3\xb2\xa1'else'>'
 pos=24;ip={1:14,276:20}[struct.unpack_from(fmt+'I',raw,20)[0]]
 while pos<len(raw):
  sec,usec,cap,size=struct.unpack_from(fmt+'IIII',raw,pos)
  pos+=16
  pkt=raw[pos:pos+cap];pos+=cap
  ver=pkt[ip]>>4
  if ver==4:proto=pkt[ip+9];off=ip+(pkt[ip]&15)*4
  elif ver==6:proto=pkt[ip+6];off=ip+40
  else:continue
  if proto not in (6,17):continue
  sport,dport=struct.unpack_from('!HH',pkt,off)
  if 23456 not in (sport,dport):continue
  payload=pkt[off+((pkt[off+12]>>4)*4 if proto==6 else 8):]
  for match in re.finditer(rb'[a-f0-9]{24}',payload):
   key=match.group().decode()
   result[key].append((sec+usec/1e6,'reply' if sport==23456 else 'request',('tcp'if proto==6 else'udp')+str(ver)))
 assert pos==len(raw)
 return result
proof=[]
if group!='longPair':
 for r,d,m in completed_long(group):
  if m['fw'] not in ('ow24','ow25'):continue
  d=d/'steady';data=read(d/'samples.json');trace={}
  for q in data:
   for k,v in q['wire_detail'].items():
    assert v['ok'] and v['token'] not in trace
    trace[v['token']]=k
  rec=dict(firmware=m['fw'],job=r['job'],run=m['id'],tests=len(trace))
  all_complete=set(trace)
  for name in ('lan','peer'):
   p=d/(name+'-wire.pcap')
   cap=extract(p)
   info=(d/(name+'-wire-capture.txt')).read_text()
   drops=int(re.search(r'(\d+) packets dropped by kernel', info)[1])
   seen=0;incomplete=collections.Counter()
   for nonce,channel in trace.items():
    frames=cap.get(nonce,[])
    directions=set(t[1]for t in frames)
    if directions=={'request','reply'}:
     seen+=1
     req=min(t[0]for t in frames if t[1]=='request');ack=max(t[0]for t in frames if t[1]=='reply')
     assert req<=ack
     if name=='lan':
      assert all(e[2]==channel for e in frames)
    else:
     incomplete['+'.join(sorted(directions)) or 'none']+=1
     all_complete.discard(nonce)
   rec[name+'_same_payload_echo']=seen
   rec[name+'_capture_drops']=drops
   rec[name+'_capture_sha256']=sha(p)
   print(r['job'],name,len(trace),seen,drops,dict(incomplete))
  rec['both_complete']=len(all_complete)
  proof.append(rec)
if group!='longPair':
 assert len(proof)==(1 if group=='samplerTrial'else 2)
 assert sum(t['tests'] for t in proof)==sum(t['requests']for t in rows if t['firmware']in ('ow24','ow25'))
 assert all(t['both_complete']==t['tests'] and t['peer_capture_drops']==t['lan_capture_drops']==0 for t in proof)
 table(suffix+'-capture',proof)

def validated_table(name):
 with (dest/(name+'.csv')).open(encoding='utf-8-sig')as input_file:return list(csv.DictReader(input_file))
chosen=read(dest/'verified-extended.json')
seen={r['firmware']:r for r in validated_table('extended')}
assert len(seen)==len(chosen)==6
for r in chosen:
 a=seen[r['firmware']]
 assert r['job']==a['job'] and r['duration_s']==int(a['duration_s'])==21600
 assert int(a['timeouts'])==int(a['process_changes'])==0
 assert all(a[k]=='True'for k in ['config_preserved','restored'])
 assert int(a['requests'])==int(a['samples'])*4
assert sum(int(r['duration_s']) for r in seen.values())==129600
print('extended crosschecked',len(seen),'requests',sum(int(r['requests'])for r in seen.values()))
