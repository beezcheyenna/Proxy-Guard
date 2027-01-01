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
  for m in re.finditer(rb'([46]-(?:tcp|udp)):(new|existing):([0-9]{7})',payload):
   key=(m[1].decode(),m[2].decode(),int(m[3]))
   result[key].append((round(sec+usec/1e6-offset,6),'reply' if sport==23456 else 'request'))
 assert pos==len(raw)
 return result
def inspect_trace(d,r):
 old=r['cpu']['before'];off=old['wall']-old['up']
 return [extract(d/(n+'-wire.pcap'),off)for n in ('lan','peer')]
def census(r,d,m):
 info=read(d/'traffic-comparison.json');s,p=inspect_trace(d,info);gaps=collections.Counter();counts=0;late=[];elapsed=[];fail=[]
 for f in sorted(d.glob('[46]-*.jsonl')):
  rows=[json.loads(l) for l in f.read_text().splitlines()]
  l,k=f.stem.rsplit('-',1)
  for i,x in enumerate(rows):
   key=l,k,x['seq']; counts+=1
   if x['error']:fail.append(key)
   for which,bucket in [('lan',s),('peer',p)]:
    types={v for t,v in bucket[key]}
    if types!={'request','reply'}:
     gaps[which+'-'+('both'if not types else ('request' if 'reply'in types else 'reply'))]+=1
     late.append(round(rows[-1]['up']-x['up'],4))
     if x.get('error'):gaps[which+'_gap_on_error']+=1
 return dict(job=r['job'],fw=m['fw'],params=r['parameters'],server=m.get('server','xray'),mode=m.get('transport','socks'),capacity=m.get('workload'),tally=counts,errors=len(fail),partial=sum(gaps.values()),missing=dict(gaps),first_gap_s_before_stream_end=max(late,default=None),last_gap_s_before_stream_end=min(late,default=None))
rows=[];traces=[];stalls=[];rawTotal=0;timeouts=0
for r in csvs('cases'):
 if r['test']!='schedule_traffic' or not r['run']:continue
 d=o/'runs'/r['run']
 if not (d/'evidence/traffic-comparison.json').exists():continue
 v=census(r,d/'evidence',read(d/'manifest.json'));rows.append(v)
 t=d/'evidence';snapshot=read(t/'traffic-comparison.json');streams=snapshot['streams']
 job=r['job'].split('/')[0]
 assert v['tally']==sum(i['samples']for i in streams) and v['errors']==sum(i['failures']for i in streams)
 assert snapshot['before']['counters']==snapshot['after']['counters'] and not snapshot['nft_monitor']['interval_mentions']
 assert all(i['packets']==0 for i in snapshot['after']['counters'])
 assert v['mode']=='vless' or v['server']=='sing-box'
 if v['partial']:assert not v['errors'] and v['first_gap_s_before_stream_end']<2
 if not v['partial']:
  assert read(d/'manifest.json')['tester_sha256']==sha(w/'src/tests/native_schedule_traffic.py')
  assert not v['partial'] and len(streams)==8
  assert snapshot['plugin_disabled']==(job in ('wireControl','peerControl','wireOff','compareOff','compareSolo','wireSolo'))
  assert all('0 packets dropped by kernel' in (t/(side+'-wire-capture.txt')).read_text().splitlines()for side in ('lan','peer'))
  traces.append(dict(job=r['job'],firmware=r['firmware'],transport=v['mode'],enabled=not snapshot['plugin_disabled'],requests=v['tally'],both_sides=v['tally'],errors=v['errors'],lan_sha256=sha(t/'lan-wire.pcap'),peer_sha256=sha(t/'peer-wire.pcap'),max_ms=round(max(st['max_rtt_ms']for st in streams),3)))
 rawTotal+=v['tally'];timeouts+=v['errors']
 if v['errors']:
  assert v['errors']>0 and not v['partial'],r['job']
  # In disabled mode the tester records timings and checks the disabled state.
  # Such runs are included in the raw totals even when the process returns success.
  if snapshot['plugin_disabled']:
   assert r['passed']=='True' and r['job'] in ('compareOff/000','wireControl/000')
   assert not snapshot['before']['counters'] and not snapshot['after']['counters']
  else:
   assert r['passed']=='False' and r['job']=='wireAlt/000' and v['mode']=='vless' and v['errors']==1
  assert snapshot['before']['counters']==snapshot['after']['counters'] and not snapshot['nft_monitor']['interval_mentions']
  lan,peer=inspect_trace(t,snapshot);limit=snapshot['reply_deadline_seconds']
  assert limit==2
  for f in sorted(t.glob('[46]-*.jsonl')):
   rr=[json.loads(l)for l in f.read_text().splitlines()]
   l,k=f.stem.rsplit('-',1)
   for ix,x in enumerate(rr):
    if not x['error']:continue
    key=l,k,x['seq'];assert x['error']=='deadline' and not rr[ix+1]['error']
    def event(side,name):
     return min(at for at,direction in side[key]if direction==name)
    a,b,c,e=event(lan,'request'),event(peer,'request'),event(peer,'reply'),event(lan,'reply')
    assert a<=b<c<=e and e-a>limit
    stalls.append(dict(job=r['job'],enabled=not snapshot['plugin_disabled'],wall_utc_epoch_s=round(a+snapshot['cpu']['before']['wall']-snapshot['cpu']['before']['up'],6),lane=l,connection=k,seq=x['seq'],configured_s=limit,lan_up=round(a,5),to_peer_ms=round((b-a)*1000,3),peer_rtt_ms=round((c-b)*1000,3),lan_rtt_ms=round((e-a)*1000,3),late_frame_recorded=True,drop_counter_delta=0,next_order_passed=True,return_path_ms=round((e-c)*1000,3),stream_max_over_1200ms=sum(st['max_rtt_ms']>1200 for st in streams),monitor_interval_updates=snapshot['nft_monitor']['interval_mentions']))
 else:assert r['passed']=='True',r['job']
assert timeouts==len(stalls),stalls
assert len(rows)==len(traces)==35 and len(set((i['firmware'],i['transport'],i['enabled'])for i in traces))==8
def group(name):
 rows0=[v for v in rows if v['job'].startswith(name+'/')]
 return sum(i['tally']for i in rows0)
assert group('wireReplay')>0 and group('wireOff')>0 and group('peerRepeat')>0
assert len([r for r in traces if r['job'].startswith('peerRepeat/') and not r['errors']])==3
active=[t for t in stalls if t['enabled']]
controls=[t for t in stalls if not t['enabled']]
assert len(stalls)==len(active)==1 and len(controls)==0
event=stalls[0]
assert (event['job'],event['lane'],event['connection'],event['seq'])==('wireAlt/000','4-tcp','new',5)
assert event['drop_counter_delta']==0 and event['next_order_passed'] and event['late_frame_recorded']
assert event['configured_s']==2 and abs(event['lan_rtt_ms']-2276.751)<.01
original,=[v for v in traces if v['job']=='wireAlt/000']
retrial,=[v for v in traces if v['job']=='wireFresh/000']
assert original['errors']==1 and original['requests']==19380 and not retrial['errors']
assert all(original[k]==retrial[k]for k in ('firmware','transport','enabled'))
assert len([t for t in traces if t['errors']==0])==34
for old,new in [('wireControl/000','wireSolo/000'),('compareOff/000','compareSolo/000')]:
 x,y=[next(v for v in traces if v['job']==j)for j in (old,new)]
 assert not x['enabled']and not y['enabled']and not y['errors'] and x['firmware']==y['firmware']=='ow24' and x['transport']==y['transport']
 a1,a2=[read(o/'runs'/next(v['run'] for v in csvs('cases') if v['job']==j)/'manifest.json') for j in (old,new)]
 assert all(a1.get(k)==a2.get(k)for k in ('fw','test','combo','mode','server','transport','workload','pace','tester_sha256'))
 assert (a2['created']>a1['end'] or a1['created']>a2['end']) and a1['ok'] and a2['ok']
rechecks=[q for q in traces if q['job'].startswith(('ipv6Repeat/','socksSolo/'))]
assert len(rechecks)==4 and all(t['firmware']=='ow24'and t['enabled']and t['transport']=='socks'and not t['errors']and t['requests']>0 for t in rechecks)
assert len({x['job'] for x in rechecks})==4
assert len({(t['firmware'],t['transport'],t['enabled'])for t in traces if not t['errors']})==8
assert len([r for r in traces if r['job'].startswith('ipv6Repeat/') and not r['errors']])==3
assert timeouts==1 and sum(t['errors'] for t in traces if t['job']!='wireAlt/000')==0
table('wire-complete',traces);save('delayed-replies',stalls)
print('all',len(rows),rawTotal,'late',timeouts,'complete retest',sum(k['requests']for k in traces),'on',sum(k['requests']for k in traces if k['enabled']),'off',sum(k['requests']for k in traces if not k['enabled']))
save('traffic-capture-coverage',rows)
