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


import datetime,struct,math
def iso(t):return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='milliseconds')
def stream(file):
    count=0;sent=0;result=collections.defaultdict(list)
    with file.open('rb') as f:
        h=f.read(24)
        assert h[:4]in [b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4']
        order='<'if h[:4]==b'\xd4\xc3\xb2\xa1'else'>'
        kind=struct.unpack_from(order+'I',h,20)[0]
        ip={1:14,276:20}[kind]
        while True:
            block=f.read(16)
            if not block:break
            sec,usec,cap,size=struct.unpack(order+'IIII',block)
            assert cap<=size and cap<=192
            pkt=f.read(cap);assert len(pkt)==cap
            count+=1
            if len(pkt)<=ip:continue
            ver=pkt[ip]>>4
            if ver==4:proto=pkt[ip+9];off=ip+(pkt[ip]&15)*4
            elif ver==6:proto=pkt[ip+6];off=ip+40
            else:continue
            if proto not in (6,17)or len(pkt)<off+8:continue
            sport,dport=struct.unpack_from('!HH',pkt,off)
            if 23456 not in (sport,dport):continue
            pos=off+((pkt[off+12]>>4)*4 if proto==6 else 8)
            if len(pkt)<=pos:continue
            for m in re.finditer(rb'([46]-(?:tcp|udp)):(new|existing):([0-9]{7})',pkt[pos:]):
                key=(m[1].decode(),m[2].decode(),int(m[3]))
                result[key].append((sec+usec/1e6,sport==23456))
    return result,count
def marks(p):
    return [min((ts for ts,reply in p if reply==q),default=None)for q in (False,True)]
def ms(a,b):return round((b-a)*1000,3)if a is not None and b is not None else None
def pct(v,j):return round(sorted(v)[round((len(v)-1)*j)],3)if v else None

group='wireConfirm26a';n=2;job=group+'/002'
r=read(o/'campaigns'/group/'progress.json')[n]
d=o/'runs'/r['ref'];e=d/'evidence';m=read(d/'manifest.json')

assert r['source_job']=='peerDrained/000'and r['state']=='review'and r['ref']=='ow24-schedule_traffic-pwx-sample-e172f6'
assert m['kvm']['enabled']and m['stopped'] and m['powered_off']and m['status']==0 and not m['ok']and m['test_rc']==1 and not m.get('export_error')
assert not (e/'traffic-comparison.json').exists()
t=log(e,'test')
assert 'PASS actual PassWall forwarding ready with protection allowing' in t and 'persistent=endpoint' in t and 'TimeoutError: timed out' in t
assert r['args']==['ow24','schedule_traffic','pwx'] and m['transport']=='socks'and m['workload']=='track'
def rows(file):return [json.loads(z)for z in file.read_bytes().splitlines()]
ev=rows(e/'runtime/events.jsonl');a=[v for v in ev if v['event']=='blocked']
assert len(a)==1
bad=a[0];probe=next(v for v in ev if v['event']=='probe' and v['time']==bad['time'])
ok=next(v for v in ev if v['event']=='healthy' and v['time']>bad['time'])
assert bad['details']['lease_write']['revocation'] and bad['details']['lease_write']['result']=='revoked'and not bad['details']['probe_ok']
assert probe['message'].count('curl=28')==2
samples=rows(e/'sampled.jsonl')
assert samples[0]['enforcement']==samples[-1]['enforcement']=='allowing'
assert sum(v['enforcement']=='blocked'for v in samples)==2
before=[n['rule']for n in read(e/'nft-before.json')if n.get('rule',{}).get('comment','').startswith('proxy-guard:')]
assert len(before)==4 and all(next(a['counter']['packets'] for a in z['expr']if 'counter'in a)==0 for z in before)
after=(e/'rules.txt').read_text()
c=list(re.findall(r'counter packets (\d+) bytes (\d+) drop comment "proxy-guard:([a-z_]+)"',after))
assert sorted((z,int(n))for n,b,z in c)==[('permit',0),('permit',19),('schedule',0),('schedule_confirmation',0)]
meta={};traces={}
for side in ('lan','peer'):
 f=e/(side+'-wire.pcap');stats=(e/(side+'-wire-capture.txt')).read_text()
 parsed,count=stream(f)
 assert int(re.search(r'(\d+) packets dropped by kernel',stats)[1])==0 and int(re.search(r'(\d+) packets captured',stats)[1])==count
 meta[side+'_pcap_sha256']=sha(f);meta[side+'_packets']=count
 traces[side]=parsed
channels=[];missing=[];keys=set();rc=0
for f in sorted(e.glob('*-new.jsonl')):
 name=f.name.split('-new')[0];seqs=rows(f);okcount=0
 assert name in ('4-udp','4-tcp','6-udp','6-tcp')
 for i,z in enumerate(seqs,1):
  assert i==z['seq']
  key=name,'new',i;keys.add(key)
  l,b=marks(traces['lan'].get(key,[]));p,q=marks(traces['peer'].get(key,[]))
  if z['error']:
   assert i<=2 and bad['recorded_uptime']<=z['up']<ok['recorded_uptime']
   assert (l is not None)==name.endswith('udp') and p is None and q is None and b is None
   missing.append(dict(job=job,channel=name,sequence=i,start_s=z['up'],elapsed_ms=z['ms'],lan_sent_payload=l is not None,peer_received_payload=False,echo_sent=False,lan_reply=False,phase='permit revoked',channel_log_sha256=sha(f)))
  else:
   assert None not in (l,p,q,b)
   okcount+=1
 assert okcount==len(seqs)-2
 channels.append(dict(job=job,channel=name,kind='new',recorded=len(seqs),complete=okcount,interrupted=len(seqs)-okcount,log_sha256=sha(f)))
assert len(channels)==4 and len(missing)==8 and len(keys)==3144
assert not set(traces['peer'])-keys
extra=set(traces['lan'])-keys
assert extra=={('4-udp','existing',0),('6-udp','existing',0)}
assert all(marks(traces['lan'][k])[0] and not marks(traces['lan'][k])[1]for k in extra)
retest='wireConfirm26b/001'
later=read(o/'campaigns/wireConfirm26b/progress.json')[1]
assert later['state']=='passed' and all(later[k]==r[k] for k in ('args','env','driver','source_job')) and later['start']>r['end']
l=o/'runs'/later['ref'];lm=read(l/'manifest.json')
assert lm['ok'] and lm['powered_off']and lm['stopped']and lm['status']==0
info=read(l/'evidence/traffic-comparison.json')
assert info['reply_deadline_seconds']==2 and len(info['streams'])==8 and all(z['samples']>0 and z['failures']==0 for z in info['streams'])
summary=dict(job=job,initial_job=r['source_job'],run=r['ref'],firmware=m['fw'],scope='An existing TCP connection could not be established during a real permit revocation. This attempt has no eight-stream summary. The four saved new-flow logs are counted separately. Captures also show two existing UDP payloads with no client outcome log. A total drop counter counts packets including retransmissions, not exchanges. It comes from the final exported ruleset rather than the missing end-of-stream measurement.',suite_passed=False,permitted_before=True,probe_timeouts=2,probe_id=bad['details']['probe'],revoked_at_s=bad['recorded_uptime'],healthy_at_s=ok['recorded_uptime'],gap_s=round(ok['recorded_uptime']-bad['recorded_uptime'],3),deadline_seconds=2,recorded_exchanges=len(keys),recorded_failures=len(missing),verified_replies=len(keys)-len(missing),extra_udp_payloads_without_client_result=len(extra),permit_counter_packets_on_export=19,verified_later_job=retest,verified_later_run=later['ref'],later_exchanges=sum(z['samples']for z in info['streams']),later_failures=0,manifest_sha256=sha(d/'manifest.json'),later_manifest_sha256=sha(l/'manifest.json'),before_sha256=sha(e/'nft-before.json'),after_sha256=sha(e/'rules.txt'),sampled_sha256=sha(e/'sampled.jsonl'),event_sha256=sha(e/'runtime/events.jsonl'),test_log_sha256=sha(e/'test.log'),**meta)
save('wire-interrupted',summary);table('wire-interrupted-channels',channels);table('wire-interrupted-deadlines',missing)
print(job,summary['recorded_exchanges'],summary['recorded_failures'],summary['gap_s'],retest,summary['later_exchanges'])
