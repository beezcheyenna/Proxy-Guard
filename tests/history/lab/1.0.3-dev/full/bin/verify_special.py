if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,hashlib,os,csv,collections
def read(p):return json.loads(p.read_text())
def lines(p):return [json.loads(x)for x in p.read_text().splitlines() if x.strip()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
root=P.cwd()
assert root==P(os.environ["W"])
groups={k:read(P(k)/'artifacts/special.json') for k in ['','h04']}
proof={}
def check(id,test,path):
 assert test and path.is_file(), (id,str(path))
 proof.setdefault(id,[]).append(str(path))
def allruns(label,k=''):
 for name,r in groups[k].items():
  if r['finished'] and r['scenario']==label:
   yield r,P(k)/'artifacts/full-retest-102/stability'/name/'evidence'
def reports(id,label,k=''):
 for r,d in allruns(label,k):
  t=d/'summary.json';a=read(t);yield a.get('result',a),t
for k in groups:
 setup=P(k)/'artifacts/setup'
 for fw in ['ow24','ow25','im24','im25','is24','is25']:
  p=next(setup.glob(fw+'-probe-*/probe.log'))
  j=json.loads(p.read_text().splitlines()[0])
  check('pkg-runtime',not j['different'] and j['runtime_files']==(96 if k else 95) and 'LAB-OK'in p.read_text(),p)
  if k:
   t=p.parent/'time-units.log';s=t.read_text()
   check('H04-units','PASS 345 fast state' in s and 'PASS 11 independent'in s,t)
 t=next(setup.glob('browser-contracts-*/contracts.log'))
 check('pkg-contracts','PASS actual SDK APK' in t.read_text() and 'PASS SDK install recipe'in t.read_text(),t)
 for label in ['h04-s3','h04-long']:
  for r,d in allruns(label,k):
   check('H04-'+('fixed'if k else 'prior'),r['suspended'] and r['hardware_wake'] and r['status']==('allowing'if k else 'blocked')and (r['fast_lag']<4 if k else r['fast_lag']>5),d/'summary.json')
 for r,d in allruns('stock-switch',k):
  check('F04',r['done'] and r['direct']==0 and r['proxy']>0 and r['cycles']==4,d/'route.json')
 for b,p in reports('R08','r08',k):
  m={i['tag']:i['status']['enforcement'] for i in b['checkpoints']}
  check('R08',m['control-open']=='allowing'and m['upper-stop-closed']=='blocked'and m['after-lower-restart']==m['new-valid-cycle']=='allowing',p)
for lab in ['h04-cycle-web','h04-cycle-pub']:
 for r,d in allruns(lab,'h04'):
  check('H04-repeat',r['wakes']==2 and r['final']=='normal'and r['status']=='allowing' and r['flows']==[4,4] and min(r['elapsed'])>=15,d/'summary.json')
for r,d in allruns('h04-wire','h04'):
 p=d/'summary.json';m=read(p)['result']['delta']
 check('H04-wire',r['suspended']and r['hardware_wake']and r['status']=='allowing'and sum(n for a,n in m.items()if a.startswith('lo_'))>0 and not any(n for a,n in m.items()if a.startswith('pgwan1_')),p)
for p in P('h04/artifacts/runs').glob('*hb_clock*/evidence/test.log'):
 d=json.loads(p.read_text().splitlines()[-1]);check('H04-clock',d['ok'] and d['count']==(38 if 'recovery_order'in str(p)else 12),p)
for lab in ['sing-switch','redirect-switch']:
 for r,d in allruns(lab):
  check('F04',r['done']and r['direct']==0 and r['proxy']>0 and r['cycles']==4,d/'route.json')
for r,d in allruns('long-udp'):
 check('F04-UDP',r['seconds']>=620 and r['direct']==0 and min(r['proxy4'],r['proxy6'])>0 and r['enforcement']=='allowing',d/'duration.json')
for r,d in allruns('udp-verify'):
 p=d/'scenario.log';s=p.read_text()
 check('F03/F05','PASS first failure visible, HTTPS good, UDP timed out, blocked'in s and 'PASS restored UDP and recovered'in s,p)
for lab in ['shifted','dnsmasq']:
 for r,d in allruns(lab):
  profiles=[r[key] for key in ('after','guard-on','guard-off','restored')if key in r]
  check('R01-LAN',profiles and all(x[t][0]==x[t][1]>0 for t in ('dns','normal_strict','socks')for x in profiles),d/'samples.jsonl')
  if r['driver']=='dnscompare':
   for key in ['guard-on','guard-off']:
    q=r[key]
    assert q['router_dns']==([191,192]if (r['fw'],key)in [('ow24','guard-off'),('ow25','guard-on')]else[192,192])
    assert q['echo']==([384,384]if key=='guard-off'else [382 if r['fw']=='ow24'else 383,384])
for r,d in allruns('timeout'):
 p=d/'scenario.log';s=p.read_text()
 check('R02',all(t in s for t in ['no early heartbeat revocation','original deadline retained','backup succeeds without interruption','blocked then recovered']),p)
for r,d in allruns('delay'):
 check('R03',r['fresh']==[4,4],d/'roll.json')
for j,t in reports('R06','cancel'):
 check('R06',j['returned_to_baseline']and not j['new_trial'],t)
for label in ('public-guard','web-guard'):
 for j,t in reports('R07',label):
  check('R07',not j['reproduced']and 0<j['first_long']-j['long_start']<5,t)
for label in ['early','late']:
 for r,d in allruns(label):
  check('R09',r['preserved']and not r['aborted_marker']and not r['firewall_left'],d/'steps.jsonl')
for label in ('mainlink','setuplink'):
 for r,d in allruns(label):
  if r['repair_rc']==0:check('R10',r['install_rc']!=0 and r['final_links']==4 and not r['marker'],d/'steps.jsonl')
for j,p in reports('R18','r18'):
 a=j['scenarios']; check('R18',len(a)==5 and sum(v['change']for v in a)==3 and all((s['first']['code'],s['next']['code'])==((409,200)if s['change']else(200,429)) for s in a),p)
for label in ['rollback','r19']:
 for j,p in reports('R19',label):
  check('R19',len(j['rotations'])==12 and all(x['latest'] for x in j['rotations'])and all(w['listed_marker']==w['raw_marker']for w in j['windows']),p)
for _,d in allruns('expiry'):
 for folder in ['20-native-expiry','30-v6-quick']:
  t=d/folder/'result.json';v=read(t)
  check('H01',not v['expired']['native']and v['expired']['guard']and not v['cycles'][0]['guard']and v['final']['enforcement']=='allowing',t)
for _,d in allruns('nikki'):
 p=d/'scenario.log';s=p.read_text()
 check('H02','PASS mismatched interface blocked'in s and 'PASS restored'in s,p)
for label in ['h03-check','h03-delay','h03-web','h03-expiry']:
 for r,d in allruns(label):
  check('H03',r['held_samples']and not r['early_recovered']and not r['active_hold']and r['final']=='allowing'and r['flows']==[True]*4,d/'checkpoints.jsonl')
  if label in ['h03-check','h03-web']:check('H03b',r['confirmed'] and not r['manual']and r['selfheal']=='0',d/'checkpoints.jsonl')
for _,d in allruns('alias'):
 p=d/'scenario.log';s=p.read_text()
 check('H05','FLOW alias YYYY'in s and 'FLOW restored YYYY'in s and 'SNAP alias allowing'in s,p)
for _,d in allruns('listener'):
 p=d/'scenario.log';s=p.read_text()
 check('H06','FLOW user YYYY'in s and 'MEASURE user allowing'in s and 'FLOW global YYYY'in s and 'FLOW restored YYYY'in s and 'MEASURE core-user blocked'in s,p)
for r,d in allruns('history'):
 v=read(d/'final-logs.json')
 check('H07/N01',not r['removed_links']and not r['old_logs']and not r['final_marker']and r['final_links']==4 and not v['details']and all(z['event']in('mode','service_stop') for z in v['entries']),d/'steps.jsonl')
for j,p in reports('N02','stop-start'):
 check('N02',len(j['cycles'])==8 and all(v['answer']=='confirmed'for v in j['cycles']),p)
ui=read(P('artifacts/ui-observations.json'))['ui']
check('LuCI',len(ui)==51 and set(x[:3]for x in ui)==set('r04 r05 r11 r12 r13 r14 r15 r16 r17'.split()),P('artifacts/ui-observations.json'))
print({k:len(v)for k,v in proof.items()})
P('artifacts/verified-evidence.json').write_text(json.dumps(proof,indent=1))


for fw in ['ow24','ow25','browser']:
 p=next(P('h04/artifacts/setup').glob(fw+'-extraunits-*/assertions.json'))
 a=read(p);check('extraunits',len(a)==(3 if fw=='browser' else 17)and all(x['status']==0 for x in a)and read(p.parent/'manifest.json')['ok'],p)
arm=P('h04/arm/art/case-h04-full')
g=arm/'guest'
meta=read(arm/'meta.json')
assert (arm/'clean-poweroff').exists() and (arm/'qemu.status').read_text().strip()=='0'and 'ARM_CASE EXIT rc=0' in (arm/'console.log').read_text()
assert meta['sizes']==[4200,1511] and meta['scale']=='full'and meta['cpus']==4
for log in ['checked','checked-final']:
 checks=(g/log).read_text().splitlines()
 assert len(checks)==99 and all(l.endswith(': OK')for l in checks) and '/usr/lib/proxy-guard/uptime.uc: OK'in checks
p=next(float(l.split()[0])for l in (g/'passwall-events.log').read_text().splitlines() if '运行完成'in l)
h=min(l['t']for l in lines(g/'peer-web.jsonl') if l['name']in ('www.gstatic.com','connectivity-check.ubuntu.com'))
n=sum(p<float(l['t'])<h and l['file']=='pw-full-request' for l in csv.DictReader((g/'generations.csv').open()))
state=lines(g/'state.jsonl')
assert state[-1]['main']['phase']=='healthy'and state[-1]['fast']['phase']=='normal' and any(x['main'].get('reason')=='等待防火墙规则核验'and x['t']<h for x in state if x.get('main'))
measurement={'guest':str(g),'runtime_ipk_sha256':sha(next(P('h04/packages').glob('*.ipk'))),'seed_metadata':meta['guard'],'rules':meta['sizes'],'ready':p,'first_peer_request':h,'seconds':h-p,'requests':n,'final':state[-1]['main']['phase'],'verified_files':len(checks)}
assert measurement['runtime_ipk_sha256']==P('h04/arm/payload.sha256').read_text().split()[0]
print('ARM64 seconds',round(h-p,2),'changes',n)
file=P('h04/artifacts/arm-measurement.json');file.write_text(json.dumps(measurement,indent=1))
check('ARM64',h>p,file)
P('artifacts/verified-evidence.json').write_text(json.dumps(proof,indent=1))

