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
summary=[];late=[];reports=[]
for r in csv.DictReader((dest/'wire-observations.csv').open(encoding='utf-8-sig')):
    d=o/'runs'/r['run']/'evidence';mf=d.parent/'manifest.json';info=read(d/'traffic-comparison.json')
    assert sha(mf)==r['manifest_sha256'] and sha(d/'traffic-comparison.json')==r['data_sha256']
    assert info['reply_deadline_seconds']==2
    pair={}
    body={k:r[k]for k in ('job','run','firmware','transport','workload','guard_enabled','passed')}
    mark={};coverage={}
    for label in ('lan','peer'):
        cap=d/(label+'-wire.pcap');stats=(d/(label+'-wire-capture.txt')).read_text()
        dropped=int(re.search(r'(\d+) packets dropped by kernel',stats)[1])
        assert not dropped,(dropped,r['run'])
        parsed,n=stream(cap)
        assert int(re.search(r'(\d+) packets captured',stats)[1])==n
        pair[label]=parsed
        mark[label+'_sha256']=sha(cap);mark[label+'_packets']=n
    total=0;success=0;loss=0;failures=0;complete=0;matched=0
    for s in info['streams']:
        data=d/(s['label']+'-'+s['type']+'.jsonl')
        lines=[json.loads(q)for q in data.read_bytes().splitlines()]
        assert len(lines)==s['samples']
        channel=dict(**body,channel=s['label'],kind=s['type'])
        count=collections.Counter();times=[]
        for seq,x in enumerate(lines,1):
            key=(s['label'],s['type'],seq)
            assert seq==x['seq']
            lan,peer=(pair[y].get(key,()) for y in ('lan','peer'))
            t1,t4=marks(lan);t2,t3=marks(peer)
            delivered=all(z is not None for z in (t1,t2,t3,t4))
            for label,z in (('lan_sent',t1),('echo_received',t2),('echo_sent',t3),('lan_reply',t4)):
                count[label]+=int(z is not None)
            count['all_legs']+=int(delivered)
            total+=1
            complete+=int(delivered)
            times.append(x['ms'])
            if not x['error']:
                success+=1
                count['complete_ok']+=int(delivered)
                continue
            count['failure']+=1
            failures+=1
            matched+=int(delivered)
            late.append(dict(**channel,sequence=seq,outcome=x['error']if x['error']=='deadline'else 'connection or IO failure',elapsed_ms=x['ms'],sent=t1 is not None,peer_received=t2 is not None,peer_replied=t3 is not None,reply_visible_on_lan=t4 is not None,all_four_marks=delivered,first_lan_utc=iso(t1)if t1 is not None else '',first_lan_reply_utc=iso(t4)if t4 is not None else '',visible_roundtrip_ms=ms(t1,t4),to_peer_ms=ms(t1,t2),echo_ms=ms(t2,t3),to_lan_ms=ms(t3,t4)))
        assert count['failure']==s['failures']
        summary.append(dict(**channel,sent=len(lines),failed=count['failure'],requests_at_lan=count['lan_sent'],requests_at_peer=count['echo_received'],replies_at_peer=count['echo_sent'],replies_at_lan=count['lan_reply'],full_exchange=count['all_legs'],success_all_marks=count['complete_ok'],median_ms=pct(times,.50),p95_ms=pct(times,.95),p99_ms=pct(times,.99),max_ms=max(times),sha256=sha(data)))
    assert total==int(r['probes'])and failures==int(r['errors'])
    reports.append(dict(**body,probes=total,missed=failures,all_four_marks=complete,missed_despite_four_marks=matched,successful_without_four_marks=success-(complete-matched),capture_drops=0,**mark))
    if success!=complete-matched:print('partial echo records on on-time replies',r['job'],success-(complete-matched))
assert len(summary)==len(reports)*8
print('reports',len(reports),'exchanges',sum(k['probes']for k in reports),'errors',len(late))
for k in [True,False]:
    part=[x for x in late if (x['guard_enabled']=='True')==k]
    print('enabled',k,'missed',len(part),'full',sum(c['all_four_marks'] for c in part),'visible_return',sum(c['reply_visible_on_lan']for c in part),'no_send',sum(not c['sent']for c in part),'no_peer',sum(not c['peer_received']for c in part))
table('wire-captures',reports)
table('wire-channels',summary)
if late:table('wire-deadlines',late)
save('wire-capture-scope',dict(match='Separate packet captures at the guest LAN and local test echo peer. Match payload by family, protocol, connection type and sequence. Each exchange may produce multiple packets. A reply visible at the LAN interface does not show that an application received it before its timeout.',duration='Elapsed milliseconds include connection establishment, sending and receiving. The receive limit is two seconds. The four marks use the first packet carrying the payload in each direction. A missing mark remains unclassified by cause.',guest_clock='Guest LAN packet time. The isolated virtual guest wall clock can drift from the host.'))
