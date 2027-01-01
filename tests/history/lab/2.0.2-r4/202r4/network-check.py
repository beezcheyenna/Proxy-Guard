if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import json,hashlib,csv,shutil
Q=P('checks')
def obj(p):return json.loads(p.read_text())
def rows(p):return [json.loads(l)for l in p.read_text().splitlines()]
def cp(p,d):
 d.mkdir(parents=True,exist_ok=True);shutil.copy2(p,d/p.name)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
result=[]
for case in sorted(P('vm/runs').glob('*-p2x-*/case.json')):
 meta=obj(case);sc=meta['scenario']
 print(case,meta['result'])
 if meta['result']!='executed':continue
 fw='ow25';e=case.parent/fw/'evidence';d=Q/'network'/sc
 assert meta[fw]['exit']==0 and meta[fw]['boot']
 cmd=meta[fw]['command'];assert cmd[cmd.index('-nic')+1]=='none'
 devs=[cmd[i+1] for i,c in enumerate(cmd) if c=='-netdev'];assert len(devs)==1 and 'addr.type=unix' in devs[0]
 pkg=next(P('kit').glob('*.apk'))
 assert sha(pkg)==meta['kit'][pkg.name] and '2.0.2-r4' in meta['installed_line']
 assert meta['kit']['guest/wire.py']==sha(P('vm/rig/guest/wire.py'))
 cp(case,d)
 cp(e/'arrivals.jsonl',d)
 cal=next(i['t'] for i in rows(e/'milestones.jsonl') if i['step']=='calibrated')
 if (e/'tls-errors.jsonl').exists():assert all(i['t']<cal for i in rows(e/'tls-errors.jsonl'))
 assert all(i['source']in ('9.9.9.20','2001:4860:99::20') for i in rows(e/'arrivals.jsonl') if i['t']>=cal)
 if sc=='reload':
  tags={i['tag'] for name in ['tcp4','tcp6','beacon'] for i in rows(e/(name+'.jsonl'))}
  assert len(tags)==890
  arrived=[i for i in rows(e/'arrivals.jsonl') if i['tag']in tags]
  assert len(arrived)==len(set(i['tag'] for i in arrived))==860
  print('identified protected probes',len(tags),'arrived',len(arrived),Counter(i['source'] for i in arrived))
 for k in ('base.txt','verify.txt','result.txt'):cp(case.parent/fw/k,d)
 for k in ('checks.jsonl','https.jsonl','samples.jsonl','milestones.jsonl','run.log','versions','tcp4.jsonl','tcp6.jsonl','beacon.jsonl','tls-errors.jsonl','live.jsonl'):
  if (e/k).is_file():cp(e/k,d)
 (d/'packages.txt').write_text(''.join(s+'\n' for s in (e/'packages-after').read_text().splitlines() if s.startswith(('luci-app-passwall2','luci-app-proxy-guard','xray-core'))))
 probes=rows(e/'checks.jsonl')
 allgood=[z for z in probes if z['result']!='ok'];print('checks',len(probes),'review',allgood[:4]);assert probes and not allgood
 https=[x for x in rows(e/'https.jsonl') if x['host']=='hb.pghb.app']
 times=Counter((x['tls'],x['group'],x['status'])for x in https)
 print('handshakes',times)
 assert len(https)>=2 and all(x['tls']=='TLSv1.3' for x in https)
 snapshots=rows(e/'snapshots.jsonl')
 keep=['version','package_release','phase','enforcement','enabled','reason','last_probe_ok','passwall_path_pending','heartbeat','last_connectivity_ok','sampled_at']
 sel=[dict(t=x['t'],key=x['key'],state={k:x['state'][k] for k in keep if k in x['state']})for x in snapshots]
 (d/'states.jsonl').write_text(''.join(json.dumps(item,ensure_ascii=False)+'\n'for item in sel))
 st={x['key']:x['state'].get('enforcement') for x in snapshots};print('states',st)
 flows={x['key']:x['paths'] for x in rows(e/'samples.jsonl')}
 if sc=='cycle':
  assert all(x['group']=='secp384r1' for x in https) and set([200,503])<=set(x['status']for x in https)
  for label,val,path in [('healthy','allowing','proxy'),('failure','blocked','silent'),('restore','allowing','proxy'),('off','off','proxy')]:
   assert st[label]==val
   for j in '01':assert flows[label+j]==[path]*4
  assert https[-1]['status']==200
 elif sc=='reload':
  assert all(x['group']=='X25519MLKEM768' for x in https)
  assert st['start']=='allowing' and st['after0']=='allowing' and flows['after0']==['proxy']*4
  spans=rows(e/'milestones.jsonl');beg=next(x['t'] for x in spans if x['step']=='reload-start');end=next(x['t'] for x in spans if x['step']=='reload-end')
  assert end>beg and any(x['t']>end and x['status']==200 for x in https)
  table=[]
  for v in ('4','6'):
   for proto in ('tcp','udp'):
    rr=rows(e/('tcp'+v+'.jsonl')) if proto=='tcp' else [x for x in rows(e/'beacon.jsonl')if x['v']==v]
    good=[x for x in rr if x['ok']];bad=[x for x in rr if not x['ok']]
    assert good and any(x['t0']<beg for x in good) and any(x['t0']>end for x in good) and rr[-1]['ok']
    table.append([proto+v,len(rr),len(good),len(bad),rr[-1]['ok']])
  print(table)
  with (d/'probes.tsv').open('w')as f:
   w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(['探针','发起','收到回显','未收到回显','末次成功']);w.writerows(table)
 else:raise ValueError(sc)
 result.append([sc,round(meta['finished']-meta['started'],1),len(probes),len(https),https[0]['group'],sum(x['status']==200 for x in https),sum(x['status']==503 for x in https),case.parent.name])
if len(result)!=2:exit(2)
with (Q/'network.tsv').open('w') as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow('场景 运行秒数 检查数 官方HTTP请求 协商组 HTTP200 HTTP503 目录'.split());w.writerows(result)

