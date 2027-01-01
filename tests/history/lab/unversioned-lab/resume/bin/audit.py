if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,os,sys,collections,time,hashlib,pathlib,re
from pathlib import Path as P
def read(path,default=None):
 try:return json.loads(path.read_text())
 except (ValueError,FileNotFoundError):return {} if default is None else default
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
a=P('artifacts');c=collections.Counter
fws=['ow24','ow25','im24','im25','is24','is25']
kinds=['standard_install','upgrade','upgrade102','active_uninstall']
combos='pwx pwxr pws pwsr p2x p2s hpt hpr nkr nkt ocr oct'.split()
p=read(P(os.environ['R'])/'artifacts/progress.json');modes=['public','web'];grid={(f,k,v):[] for f in fws for k in combos for v in modes};lc={(f,t):[] for f in fws for t in kinds}
others=[];discrep=[];bad=[];hanging=[];started=[];kvm=0
for fn in sorted(a.glob('runs/*/manifest.json'),key=lambda x:x.parent.name[-23:]):
 d=read(fn);j=d.get('id');f=d.get('fw');k=d.get('combo');t=d.get('test');e=fn.parent/'evidence'
 if d.get('phase')!='finished':continue
 infra=bool(d.get('powered_off') and d.get('stopped') and d.get('status')==0 and not d.get('capture_error') and not d.get('export_error')and d.get('kvm',{}).get('enabled'))
 kvm+=int(infra)
 ok=bool(d.get('ok')and infra and d.get('test_rc')==0)
 if not infra:discrep.append(j)
 if t in kinds:
  detail={}
  if t in kinds[1:3]:
   ok=ok and (e/'before.uci').is_file() and (e/'after.uci').is_file() and sha(e/'before.uci')==sha(e/'after.uci') and read(e/'status.json').get('enforcement')=='off' and d.get('preinstall_rc')==d.get('upgrade_rc')==0
   if ok:detail['config_digest']=sha(e/'after.uci')
  else:
   z=read(e/('install.json'if t==kinds[0]else 'active-uninstall.json'));ok=ok and z.get('ok') and bool(z.get('checks'));detail['checks']=len(z.get('checks',[]))
   if t==kinds[0]:
    expected=sha(next(P('packages').glob('*.ipk'if f.endswith('24')else '*.apk')))
    ok=ok and expected==z.get('package_sha256')
    detail['package_digest']=z.get('package_sha256')
  lc[f,t].append(dict(id=j,ok=bool(ok),**detail))
  if not ok:bad.append([j,d.get('failure_phase','audit')])
 elif t in ('client_pair','client_guard'):
  pair=read(e/'native-client-pair-result.json')
  for v in modes if t=='client_pair'else [d['mode']]:
   r=pair.get('modes',{}).get(v,{})
   raw=read(e/('client-pair/'+v+'/integration.json' if t=='client_pair' else 'pg-integration-result.json'))
   good=bool(infra and raw.get('ok')and raw.get('case')==k and raw.get('checks'))and (ok if t=='client_guard'else bool(r.get('status')=='passed'and r.get('ok')and r.get('coverage_scope')=='full'and r.get('test_processes_drained')and r.get('exit')==0))
   rec=dict(id=j,ok=good,checks=len(raw.get('checks',[])),seconds=raw.get('seconds'))
   if not good:
    err=str(raw.get('error',''))
    typ=next((line.strip().split(': ',1)[-1].split(': {')[0][:140] for line in err.splitlines() if 'AssertionError: 'in line or 'CalledProcessError: 'in line),None)
    phase=typ or (err.splitlines()[-1][:110] if err else d.get('failure_phase','')+' '+r.get('status',''))
    rec.update(reason=phase);bad.append([j,v,phase])
   grid[f,k,v].append(rec)
 else:others.append(dict(id=j,ok=ok))
spec=[]
for fn in sorted(a.glob('full-retest-102/stability/*/manifest.json')):
 d=read(fn)
 if d.get('phase')!='finished':continue
 valid=bool(d.get('ok') and not d.get('after_error') and not d.get('export_error') and d.get('kvm',{}).get('enabled') and d.get('powered_off') and d.get('stopped') and d.get('status')==0 and d.get('scenario_rc')==0)
 spec.append(dict(id=d['id'],fw=d['fw'],scenario=d['scenario'],completed=valid))
 if not valid:bad.append([d['id'],d.get('error')])
def counts(z):
 return dict(total=len(z),finished=sum(bool(y)for y in z.values()),first=sum(bool(y and y[0]['ok'])for y in z.values()),passed=sum(any(u['ok']for u in y)for y in z.values()),retry=sum(len(y)>1 for y in z.values()),assertions=sum(next((u.get('checks',0)for u in y if u['ok']),0)for y in z.values()))
summary=dict(compatibility=counts(grid),lifecycle=counts(lc),special_completed=sum(r['completed'] for r in spec),special_finished=len(spec),infra_errors=discrep,kvm_runs=kvm,queue=p['counts'],by_fw={f:counts({k:v for k,v in grid.items()if k[0]==f})for f in fws})
data=dict(summary=summary,grid={'.'.join(k):v for k,v in grid.items()},lifecycle={'.'.join(k):v for k,v in lc.items()},special=spec,other=others,failures=bad)
P('artifacts/audit.json.new'+str(os.getpid())).write_text(json.dumps(data,ensure_ascii=False,indent=1));P('artifacts/audit.json.new'+str(os.getpid())).replace(a/'audit.json')
print(time.strftime('%H:%M:%S',time.gmtime()),'queue',p['counts'],'special',summary['special_completed'],'/',len(spec),'infra',len(discrep))
for cat in ('compatibility','lifecycle'):print(cat,summary[cat])
if 'all'in sys.argv:
 for b in bad:print(*b)
else:
 for k,l in grid.items():
  if l and not any(i['ok']for i in l):print(*k,len(l),l[-1].get('reason','')[:94])
 for k,l in lc.items():
  if l and not any(i['ok']for i in l):print(*k,len(l),'failed')
 for d in spec:
  if not d['completed']:print('special',d['id'])
