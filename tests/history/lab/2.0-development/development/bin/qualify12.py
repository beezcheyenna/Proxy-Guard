if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v12'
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

import ast
def one(job,success):
 row,=[r for r in csvs('cases')if r['job']==job]
 base=o/'runs'/row['run']
 assert row['manifest_sha256']==sha(base/'manifest.json')
 m=read(base/'manifest.json')
 assert m['stopped'] and m['powered_off'] and m['status']==0 and m['kvm']['enabled']
 assert m['ok']==(row['passed']=='True')==success
 return row,base/'evidence',m
def outcomes(job,ok=True):
 r,d,m=one(job,ok)
 v=read(d/'traffic-comparison.json')
 lan,peer=inspect_trace(d,v)
 assert m['tester_sha256']==sha(w/'opt/proto/traceflush1.py')
 errors=[];ids=set()
 for f in sorted(d.glob('[46]-*.jsonl')):
  label,tag=f.stem.rsplit('-',1)
  for l in f.read_text().splitlines():
   p=json.loads(l)
   key=label,tag,p['seq']
   assert key not in ids
   ids.add(key)
   for scope in [lan,peer]:
    assert {kind for t,kind in scope[key]}=={'request','reply'},(job,key)
   if p['error']:
    assert p['error']=='deadline'
    sent=min(t for t,k in lan[key] if k=='request')
    received=min(t for t,k in lan[key] if k=='reply')
    assert received>sent+2
    errors.append(dict(key=key,wait_ms=p['ms'],captured_ms=round(1000*(received-sent),3),peer_ms=round(1000*(min(t for t,k in peer[key]if k=='reply')-min(t for t,k in peer[key]if k=='request')),3)))
 warmup={(s['label'],'existing',0)for s in v['streams']if s['type']=='existing'}
 assert len(warmup)==4 and not ids.intersection(warmup)
 assert all({q for _,q in side[i]}=={'request','reply'}for i in warmup for side in (lan,peer))
 assert len(v['streams'])==8 and set(lan)==set(peer)==ids|warmup and len(ids)==sum(q['samples'] for q in v['streams'])
 assert sum(q['failures']for q in v['streams'])==len(errors) and bool(errors)!=ok
 assert v['reply_deadline_seconds']==2
 for side in ['lan','peer']:assert '0 packets dropped by kernel' in (d/(side+'-wire-capture.txt')).read_text()
 return dict(job=job,firmware=r['firmware'],server=m.get('server','xray'),transport=m['transport'],disabled=v['plugin_disabled'],deadline=v['reply_deadline_seconds'],warmup_complete=len(warmup),both_complete=len(ids),delays=errors,lan_sha256=sha(d/'lan-wire.pcap'),peer_sha256=sha(d/'peer-wire.pcap'))
def assess():
 rr=read(dest/'rerun-findings.json')
 def link(job,kind,why,other):
  old,d,m=one(job,False)
  for k in other:
   n,e,a=one(k,True)
   assert [n[x] for x in ['firmware','test','parameters']]==[old[x] for x in ['firmware','test','parameters']]
  finding=dict(type=kind,finding=why,comparisons=' '.join(other))
  assert rr.setdefault(job,finding)==finding
 for i in [0,1]:
  job='policyVerify/%03d'%i
  r,d,m=one(job,False)
  assert m.get('error')=='newlines in serial commands'
  assert not (d/'test.log').exists()
  link(job,'lab transport','Serial guest command rejected the multiline test wrapper before execution. Replayed with a single command.',['policyVerify2/%03d'%i])
 prior,d,m=one('procdRecheck/001',False)
 a=read(d/'procd/complete.json')
 assert not a['ok'] and a['original_configuration_restored'] and len(a['cycles'])==8
 assert a['failure_status']['enforcement']=='allowing' and 'procd restores all four roles after a genuine process failure' in a['error']
 assert all(i['running'] for i in a['final_service']['proxy-guard']['instances'].values())
 replays=[]
 for r,d,m in campaign('recoveryCorrected'):
  v=read(d/'procd/complete.json')
  assert v['ok'] and v['original_configuration_restored'] and len(v['cycles'])==8
  assert m['tester_sha256']==sha(w/'opt/pg13/procd4.py')
  a1=v['after_kill'];last=a1['transitions'][-1]
  assert a1['new'] and a1['new']!=a1['old']and last['seconds']<25
  assert set(last['supervised'])==set(last['running'])=={'instance1','supervisor','heartbeat','fast_watch'}
  assert last['running']['instance1']==int(a1['new'].split(':')[0])
  replays.append(dict(job=r['job'],cycles=len(v['cycles']),respawn=round(last['seconds'],4),roles=len(last['supervised']),sha256=sha(d/'procd/complete.json')))
 assert len(replays)==4
 link('procdRecheck/001','test synchronization','Immediate post-kill check found an incomplete process list. Test reread a disappearing pidfile and lacked a joint respawn check. Used one deadline to verify a new process and all four supervised roles.',[r['job']for r in replays])
 _,d,m=one('wireControl/000',False)
 assert 'setup_info' in (d/'test.log').read_text() and not (d/'traffic-comparison.json').exists()
 assert m['tester_sha256']==sha(w/'opt/proto/traceflush1.py')
 control=[outcomes(r['job']) for r,_,_ in campaign('wireControlCheck')]
 assert len(control)==2 and all(x['disabled']and x['transport']=='vless' for x in control)
 link('wireControl/000','setup call','One setup_info call returned status 4 before traffic started. No cause established. Two exact reruns passed with unmodified code.',[r['job'] for r in control])
 trial=outcomes('peerRepeat/002',False)
 assert len(trial['delays'])==2 and trial['both_complete']==19496
 repeats=[outcomes(r['job'])for r,_,_ in campaign('peerLateAgain')]
 assert len(repeats)==3 and all(x['server']=='sing-box' and x['transport']=='socks' and not x['disabled'] for x in [trial]+repeats)
 link(trial['job'],'late replies','Two IPv6 responses arrived beyond 2 s. Both captures contain the requests and replies. Retained as timeouts at the original threshold.',[x['job']for x in repeats])
 save('rerun-findings',rr)
 save('supplemental-checks',dict(recovery=replays,trace_control=control,late=trial,late_repeats=repeats))
 print('verified',len(rr),'linked cases',sum(x['both_complete']for x in control+repeats),'successful wire exchanges')
assess()
