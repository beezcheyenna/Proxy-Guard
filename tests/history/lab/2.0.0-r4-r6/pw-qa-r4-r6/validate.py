if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,re,hashlib,sys,time
from collections import Counter
from pathlib import Path as P
from analyze import sha,obj,dump,lines,utc
from vmguard import vmstate,Q
assert P.cwd()==Q
records=obj(P('reports/observed.json'))
logs=lines(P('logs/vm.jsonl'))
ended='--final'in sys.argv
launched=[i for i in logs if i['event']=='boot']
exited=[i for i in logs if i['event']=='exited']
maxvm=max(i['count']for i in logs)
assert 0<=maxvm<=2 and not any(z['event']=='excess-abort'for z in logs)
closed={z['pid']:z['rc'] for z in exited}
if ended:
 assert not vmstate()and len(launched)==len(exited)==len(records) and all(z['status']=='executed' for z in records)
 assert {z['pid']for z in launched}==set(closed) and set(closed.values())=={0}
 assert logs[-1]['event']=='dispatcher_end' and logs[-1]['count']==0
 assert all(t.is_file()and t.name in ('slot0','slot1')and t.stat().st_size==0 for t in P('staging').iterdir())
done=[r for r in records if r['status']=='executed']
assert done
observations=[]
mounts=None
for r in done:
 run=r['pair']+'-'+r['version']
 p=P('runs')/r['folder'];c=obj(p/'case.json');m=c['is24'];args=m['command'];d=p/'is24/evidence'
 assert m['boot']and m['exit']==0 and closed[m['pid']]==0 and c['pair']==run
 assert any(z['run']==run and z['pid']==m['pid']for z in launched)
 common=m['base_chain']+m['mounts'][1:]
 if mounts is None:mounts=common
 assert common==mounts
 assert all(not z.startswith(('user,','tap,','bridge,','socket,listen=','vde,','vhost-user,'))for z in args)
 assert args[args.index('-nic')+1]=='none' and '-nodefaults'in args and args.count('-netdev')==1
 assert re.fullmatch('stream,id=only,server=on,addr.type=unix,addr.path='+str(Q)+'/staging/[a-f0-9]{8}/link',args[args.index('-netdev')+1])
 assert args[args.index('-smp')+1]=='3' and args[args.index('-m')+1]=='2050'
 assert all('if=virtio,format=raw,readonly=on,file='+fn in args for fn in m['mounts'])
 assert r['fw']=='is24'and r['client']=='pwxr'
 assert r['env']==['luci-app-passwall - 26.12.13-r1','xray-core - 26.11.9-r1']
 a,b=r['span'];marks=lines(d/'milestones.jsonl')
 assert not r['observer']and not r['faults']and r['verified']and r['installed']==c['installed_line']
 assert any(i['step']=='panel:inbound'and i['protocol']=='vless'and i['network']=='tcp'and not i['tls'] and i['count']==1 for i in marks)
 assert any(i['step']=='client:prepare' and i['way']=='redirect' for i in marks)
 assert any(i['step']=='client:import' and i['core']=='xray' for i in marks)
 assert all(k in (d/'last-guard.uci').read_text()for k in ["option passwall_watch '1'","option passwall_log_watch '1'","option mode 'guard'"])
 for g in ('wan4','wan6','gateway4','gateway6'):
  assert r[g][1]>100
 assert not any(i.get('flag')for i in lines(d/'https.jsonl')if a<=i['t']<=b)
 assert not any(k['name']=='status.json'and k.get('value',{}).get('last_probe_ok')is False for k in lines(d/'file-events.jsonl')if a<=k['t']<=b)
 traffic=[i for i in lines(d/'sent.jsonl')if a<=i['start']and i['t']<=b]
 ids=[j['tag'] for i in traffic for j in i['probes']]
 assert len(set(ids))==len(ids)==r['tx']
 assert all([k['version']+k['proto']for k in i['probes']]==['4tcp','4udp','6tcp','6udp']for i in traffic)
 wanted=set(ids)
 sources={i['tag']:i['source']for i in lines(d/'arrivals.jsonl')if i['tag']in wanted}
 assert len(sources)==r['rx']
 assert all(src in ['9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1','10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60']for src in sources.values())
 lockholds=[(i['label'],i['target'],i['pid']) for i in r['artificial']if i['stage']=='held']
 locks=lines(d/'lock-owners.jsonl')
 checks=[]
 for label,sec,pid in lockholds:
  z=next(i for i in r['artificial'] if i['label']==label and i['stage']=='held')
  e=next(i for i in r['artificial'] if i['label']==label and i['stage']=='released')
  before=z['t'];after=e['t']
  assert e['rc']==0 and e['elapsed']>=sec and e['elapsed']<sec+.4
  assert any('READ' in detail and str(pid)in detail.split() for detail in z['detail'])
  assert any(any(j[0]=='/var/run/fw4.lock' and j[1]==str(pid)and j[3:] == ['held','READ'] for j in i['owners'])for i in locks if before-.1<=i['t']<=after)
  changes=sum(1 for z in lines(d/'events.jsonl')if before<=z['t']<=after and z['table']=='passwall'and z['name']=='psw_black' and z['op'] in (12,14))
  checks.append([label,sec,round(e['elapsed'],3),changes])
 assert len(checks)==(6 if 'focus' in r['pair']else 0)
 observations.append(dict(id=run,pid=m['pid'],dir=str(p),iso=True,after_warmup=r['duration'],checks=checks,unanswered=r['timeout'],absent=r['absent'],path_mismatch=len(r['wrong'])+len(r['keep_direct']),sources=Counter(sources.values()),cfg=r['cfg']))
pairs=[]
for name in sorted({i['pair'] for i in done}):
 pair=sorted([i for i in done if i['pair']==name],key=lambda r:r['version'])
 if len(pair)!=2 and not ended:continue
 assert [r['version'] for r in pair]==['r4','r6']
 q1,q2=[obj(P('runs')/i['folder']/'case.json') for i in pair]
 assert {k:v for k,v in q1['kit'].items()if k!='version'and not k.endswith(('.ipk','.pem'))}=={k:v for k,v in q2['kit'].items()if k!='version'and not k.endswith(('.ipk','.pem'))}
 assert all(pair[0][k]==pair[1][k]for k in ('cfg','program','params','task','source','env'))
 pairs.append(name)
anchors=obj(P('inventory/bases.json'));before=obj(P('report/base-readback.json'))
assert all(before['observed'][k]==anchors[k][1] for k in mounts)
if ended:
 for k in mounts:assert sha(P(k))==anchors[k][1]
 for v in ('r4','r6'):
  hashes=obj(P('checks')/(v+'.json'))
  assert len(hashes['items'])==12 and all(sha(P('bundles')/v/k)==h for k,h in hashes['items'].items())
summ=dict(peak=maxvm,started=len(launched),exited=len(exited),sample_rows=len(logs),first=utc(logs[0]['time']),last=utc(logs[-1]['time']),final=ended,matching_pairs=pairs,pre_after_same_digest=mounts if ended else None,checks=observations)
dump('cross-check.json',summ)
print('verified',pairs,'peak',maxvm,'records',len(observations),'final',ended)
for rec in observations:
 if rec['checks']:print(rec['id'],rec['checks'])

