if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,subprocess as sp,time,shutil,threading,concurrent.futures,re
from pathlib import Path as P
from case import names,HB_CASES
w=P(os.environ['W']);out=P(os.environ['out']);tag=os.environ["tag"]
assert w==P.cwd() and w in out.parents and out.name==tag
assert tag=='v14'
old=w/'artifacts/v10/campaigns'
drivers={}
for name,keys in {
'case':'life policy critical heart regression retries moreAPI clientSchedule clientRetryOct hptRepeat',
'cold':'cold','bootcheck':'reboots','guard':'wake2','heartbeat_extra':'plusHeart','equal':'replaceV2','service_gap':'gapwatcher gapscheduler','small':'smaller',
'extra':'boundary finalMatrix pressure dnsConfirm protocols focused precise wireProtocols kernel',
'shadow_link':'shadowCheck','trust_driver':'stockTrust','trace_hp':'hpTrace','matrixfix1':'matrixStatus matrixExit','monitorProof1':'monitorProof1','monitorProof2':'monitorProof2','powerguard':'power',
'trojan7':'trojanStrict trojanFinal trojanProbe trojanCheck trojanVerbose trojanTrace','trojan12':'trojanPinned','clockdriver1':'clockCheck clockRepeat',
'legacy12':'legacyClient legacyBoot','faultcompat3':'bootFault bootFinal bootVerify','lost10':'lostBoot','conflicttest1':'externalOff',
'session_v6':'installFinal liveInstall liveVendors','session_v4':'liveSession','session_v5':'uciDrafts','setupmore12':'setupExtended setupFinal',
'procd13_2':'supervise','procd13_3':'superviseStress','procd13_4':'superviseTrace',
'optional11':'optLogs precision optEdges gateProof recoverGate scheduleHold outageFinal','pair_amb2':'pairComplete pairDeps','resumetest2':'guardProof',
'timingextra2':'tlsRepeat tlsLimits tlsBounds tlsVariants','schedulefix2':'scheduleFinal','udp_dual1':'dualUDP',
'traceflush1':'wireAlt wireReplay wireOff socksAlt slowAlt compareOff wireDrained wireControl peerDrained peerControl'
}.items():
 for key in keys.split():
  assert key not in drivers
  drivers[key]=name
def configure(k,args):
 args=args.copy();test=args[1]
 e={};task=drivers[k]
 if k=='life' and test=='package_replacement':task='ready12'
 if k=='pressure':task='pressure12'
 if k=='dnsConfirm':task='dns12'
 if k=='legacyBoot':args=['%s'%args[0],test,'pws']
 if k=='regression':
  if test=='udp_retry':args=[args[0],test,'pws']
  if test=='procd_budget':task='procd13_2'
 if k=='optEdges':
  if test=='ambiguous':task='pair_amb2'
  if test.startswith('tls_'):task='timingextra2'
 if k=='boundary' and test=='monitor_snapshot':task='monitorProof2'
 if k=='wireProtocols' and test=='wire_trojan':task='trojan7'
 if k in ['gapwatcher','gapscheduler']:e['LAB_CLIENT_GAP']=k[3:]
 if k in ['shadowCheck','stockTrust','protocols']:e['PG_SUPP']='late10p'
 elif k=='dnsConfirm':e['PG_SUPP']='obs6'
 elif k in ['power']:e['PG_SUPP']='pow10'
 elif task in ['extra','pressure12','trace_hp','matrixfix1','monitorProof1','monitorProof2','trojan7','trojan12']:e['PG_SUPP']='late10'
 if task=='traceflush1':
  wire=k.startswith('wire')
  cap=('disabled' if k in ('wireControl','wireOff')else 'raised') if wire else ('control' if k in ('peerControl','compareOff')else'track')
  e.update(PG_LAB_CAPACITY=cap,PG_WIRE_TRANSPORT='vless' if wire else 'socks',PG_PACE='4' if k=='slowAlt' else '1',PG_CAPTURE_UDP='1')
  if not wire:e.update(PG_LAB_ENDPOINT='sing-box')
 assert (w/'bin'/(task+'.py')).is_file()
 if 'PG_SUPP' in e:assert (w/'opt/proto'/('extra-'+e['PG_SUPP']+'.raw')).is_file()
 return task,args,e
base={f.parent.name:json.loads(f.read_bytes())for f in old.glob('*/progress.json')}
assert set(base)-{'compat','longPair','endurance'}==set(drivers),set(base)^set(drivers)
groups={};flat=[]
# Repeat the previously noisy and highest risk paths early, then rotate across all test families.
priority='pressure boundary regression wireProtocols dualUDP power life cold installFinal protocols kernel focused gateProof guardProof clockCheck gapscheduler gapwatcher monitorProof2 heart reboots wake2 critical optLogs optEdges wireDrained peerDrained setupFinal tlsLimits policy scheduleHold scheduleFinal precision'.split()
ordered=priority+sorted(set(drivers)-set(priority))
for k in ordered:
 group=[]
 for r in base[k]:
  i=r['index'];assert i==len(group)
  driver,args,env=configure(k,r['args'])
  group.append(dict(args=args,index=i,state='queued',series=k,driver=driver,env=env))
 groups[k]=group
assert len(ordered)==len(groups)
for k in priority:flat+=groups[k][:2]
for i in range(max(map(len,groups.values()))):
 for k in ordered:
  if i<len(groups[k]) and (i>=2 or k not in priority):flat.append(groups[k][i])
# The revised pre-removal hook is exercised first. Delay the wake tests
# until the two special boot images have passed their checks.
focus='life installFinal liveInstall liveVendors liveSession replaceV2'.split()
flat.sort(key=lambda r:focus.index(r['series'])if r['series']in focus else (8 if r['series']=='wake2'else 7))
assert len(flat)==sum(map(len,groups.values())) and len({(r['series'],r['index'])for r in flat})==len(flat)
keep='life installFinal liveInstall liveVendors liveSession replaceV2 uciDrafts reboots legacyClient legacyBoot cold'.split()
assert not set(keep)-set(ordered)
old22=w.parent/'other17/artifacts/v14/campaigns'
for k,v in groups.items():
 ref=json.loads((old22/k/'progress.json').read_bytes())
 assert [(x['args'],x.get('env',{}),x['driver'])for x in v]==[(x['args'],x.get('env',{}),x['driver']) for x in ref]
 for r in v:
  if r['args'][1]in ('package_replacement','active_uninstall','standard_install','upgrade','upgrade102','cold_boot'):assert k in keep
ordered=keep
groups={k:groups[k]for k in keep}
flat=[r for r in flat if r['series']in keep]
print('direct packaging',[(k,len(groups[k]))for k in ordered])
print(len(ordered),'groups',len(flat),'runs',flush=True)
if sys.argv[1:] == ['--check']:sys.exit(0)
assert sys.argv[1:]==['--launch']
assert all(not (out/'campaigns'/k).exists() for k in ordered)
(out/'stability').mkdir(exist_ok=True)
for k,rs in groups.items():
 d=out/'campaigns'/k;d.mkdir()
 (d/'progress.json').write_text(json.dumps(rs,indent=1))
mutex=threading.Lock()
def report(row,state,**kv):
 with mutex:
  row.update(state=state,**kv);k=row['series'];d=out/'campaigns'/k
  f=d/'progress.tmp';f.write_text(json.dumps(groups[k],indent=1));f.replace(d/'progress.json')
  print(time.strftime('%H:%M:%S'),k,row['index'],state,' '.join(row['args'][:4]),flush=True)
def run_one(row):
 dest=out/'campaigns'/row['series']
 task=row['driver']
 while True:
  if not (dest/'pause').exists() and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>9*1024**2:break
  time.sleep(6)
 assert shutil.disk_usage(dest).free>16*2**30
 path=dest/(str(row['index']).zfill(3)+'-'+'-'.join(row['args'][:2])+'.log')

 report(row,'running',start=time.time(),log=str(path))
 with path.open('xb')as file:
  p=sp.run(['python3','-B','-u','bin/'+task+'.py',*row['args']],stdout=file,stderr=sp.STDOUT,stdin=sp.DEVNULL,env={**os.environ,**row['env']})
 passed=False;detail='';ref=None
 try:
  f=path.read_text(errors='replace')
  ids=list(dict.fromkeys(re.findall(r'\b(ow2[45]-[a-zA-Z0-9_-]+?-\d{8}T\d{6}Z-[a-f0-9]{6}|i[ms]2[45]-[a-zA-Z0-9_-]+?-\d{8}T\d{6}Z-[a-f0-9]{6})\b',f)))
  ref=ids[-1]
  evidence=out/('stability' if task=='guard' else 'runs')/ref
  m=json.load(open(evidence/'manifest.json'))
  passed=bool(p.returncode==0 and m['ok'] and m['powered_off'] and m['stopped']and m['status']==0 and not m.get('capture_error')and not m.get('export_error'))
  if not passed:detail=m.get('error') or 'lifecycle or export'
  system=evidence/'evidence/system.log'
  if system.exists():
   faults=re.findall(r'^.*(?:segfault at |general protection fault|kernel panic|uncaught exception|BUG:|Assertion failed).*$',system.read_text(errors='replace'),re.M|re.I)
   if faults:passed=False;detail='log inspection: '+str(faults[:2])[:400]
 except Exception as e:detail=str(e)
 report(row,'passed' if passed else 'review',rc=p.returncode,ref=ref,end=time.time(),detail=detail)
 return passed

active=0
todo=iter(flat)
def worker():
 global active
 ok=0
 while True:
  item=None
  with mutex:
   p=out/'queue.limit';lim=p.read_text().strip() if p.is_file() else '2'
   lim=int(lim) if lim.isdecimal()else 0
   if active<lim:
    item=next(todo,None)
    if item is None:return ok
    active+=1
   elif all(r['state']!='queued' for r in flat):return ok
  if item is None:time.sleep(2);continue
  try:
   if run_one(item):ok+=1
  except Exception as e:
   report(item,'review',detail=str(e),rc=199,end=time.time())
  finally:
   with mutex:active-=1
with concurrent.futures.ThreadPoolExecutor(15) as pool:
 futures=[pool.submit(worker) for _ in range(15)]
 passed=sum(f.result()for f in futures)
print(passed,'passed of',len(flat))
sys.exit(int(passed!=len(flat)))
