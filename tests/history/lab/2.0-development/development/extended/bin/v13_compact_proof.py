if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,csv,collections,re
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
def table(n,v):
 with (d/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as h:
  c=csv.DictWriter(h,list(v[0]));c.writeheader();c.writerows(v)
def passed(name,location=o,count=None):
 l=read(location/'campaigns'/name/'progress.json')
 if count:assert len(l)==count
 for r in l:
  if r['state']!='passed':continue
  a=location/'runs'/r['ref'];m=read(a/'manifest.json')
  assert m['kvm']['enabled'] and m['powered_off'] and m['stopped'] and m['status']==0 and m['ok'] and not any(m.get(k)for k in ['error','capture_error','export_error'])
  yield r,m,a/'evidence'
small=[]
for r,m,e in passed('smaller',o,4):
 assert m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='512'
 a,b=[(e.parent/name).read_text()for name in ('low-before.log','low-after.log')]
 ram=[int(re.search(r'MemAvailable:\s+(\d+)',log)[1])for log in [a,b]]
 assert max(ram)<512*1024 and min(ram)>0 and 0<int(re.search(r'MemTotal:\s+(\d+)',a)[1])<=512*1024
 f=e/'native-client-pair-result.json'
 t=read(f);assert t['ok']and t['case']==m['combo'] and t['reset']['status']=='verified' and set(t['modes'])=={'web','public'}
 total=0
 for k,v in t['modes'].items():
  st=read(e/'client-pair'/k/'integration.json')
  assert st['ok'] and len(st['checks'])==v['checks']>=30 and v['coverage_scope']=='full' and v['test_processes_drained']
  total+=len(st['checks'])
 assert not re.search('killed process|out of memory|segfault|oom-killer',(e/'system.log').read_text(errors='replace'),re.I)
 small.append(dict(firmware=m['fw'],client=m['combo'],run=m['id'],mem_mib=512,vCPU=1,available_start_kib=ram[0],available_end_kib=ram[1],modes=2,checks=total,proof_sha256=sha(f)))
assert len(small)==4;table('x86-compact',small)
print('low RAM runs',len(small),'checks',sum(t['checks'] for t in small))
equal=[]
for r,m,e in passed('replaceV2',o,2):
 f=e/'replacement-result.json'
 v=read(f);t=read(e/'replacement-timing.json')
 assert v['samples_during']>0 and t['samples_during']==v['samples_during']
 suffix='ipk' if m['fw']=='ow24' else 'apk'
 prior=next((P(os.environ['PRIOR'])/'artifacts/v7/final-set').glob('*x86_64.'+suffix));latest=next((o/'gnu17-set').glob('*x86_64.'+suffix))
 assert sha(latest)==v['candidate_sha256'] and sha(prior)==v['release_sha256'] and sha(prior)!=sha(latest)
 trace=[json.loads(l)for l in (e/'replacement-wire.jsonl').read_text().splitlines(keepends=True) if l.endswith('\n')]
 during=[row for row in trace if row['start']<=v['installer_finished'] and row['end']>=v['installer_started']]
 assert len(during)==v['samples_during'] and all(len(row['echo'])==4 and not any(row['echo']) for row in during)
 body=(e/'test.log').read_text()
 assert all(k in body for k in ('previous 2.0.0 package actual payload verified','installed candidate uses the manifest hashes','rollback selected actual binary and script hashes','reinstall selected actual binary and script hashes','rollback retains configuration, API owner and version'))
 equal.append(dict(firmware=m['fw'],format=suffix,forced_reinstall=True,old_package_sha256=sha(prior),new_package_sha256=sha(latest),during_rounds=len(during),replies=0,retained_request=True,config_preserved=True,rollback_verified=True,run=m['id'],report_sha256=sha(f)))
assert len(equal)==2;table('same-version',equal)
print('same version reinstalls',len(equal),'requests blocked',sum(t['during_rounds']*4 for t in equal))
