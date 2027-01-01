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
initial=[]
def observations(p):return [json.loads(l)for l in p.read_bytes().splitlines()if l]
def low_memory():
 for f in sorted(o.glob('x86-reduced/*/manifest.json')):
  m=read(f)
  if not m.get('stopped'):continue
  if not m['ok']:
   raise AssertionError(f.parent.name)
  assert m['kvm']['enabled'] and m['powered_off'] and m['status']==0 and m['ok'] and not any(m.get(k)for k in ['error','capture_error','export_error']),f.parent.name
  yield f.parent.name,m,f.parent/'evidence'
small=[]
for r,m,e in low_memory():
 assert m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='256'
 a,b=[(e.parent/name).read_text()for name in ('low-before.log','low-after.log')]
 ram=[int(re.search(r'MemAvailable:\s+(\d+)',log)[1])for log in [a,b]]
 assert max(ram)<256*1024 and min(ram)>0 and 0<int(re.search(r'MemTotal:\s+(\d+)',a)[1])<=256*1024
 f=e/'native-client-pair-result.json'
 t=read(f);assert t['ok']and t['case']==m['combo'] and t['reset']['status']=='verified' and set(t['modes'])=={'web','public'}
 total=0
 for k,v in t['modes'].items():
  st=read(e/'client-pair'/k/'integration.json')
  assert st['ok'] and len(st['checks'])==v['checks']>=30 and v['coverage_scope']=='full' and v['test_processes_drained']
  total+=len(st['checks'])
 assert not re.search('killed process|out of memory|segfault|oom-killer',(e/'system.log').read_text(errors='replace'),re.I)
 small.append(dict(firmware=m['fw'],client=m['combo'],run=m['id'],mem_mib=256,vCPU=1,available_start_kib=ram[0],available_end_kib=ram[1],modes=2,checks=total,proof_sha256=sha(f)))
assert not initial
print('initial',len(initial),'complete',[(z['firmware'],z['client'],z['checks']) for z in small])
if os.environ.get('INTERIM'):quit()
retests=[v for v in small if v['firmware']=='ow25'and v['client']=='p2s']
assert len(retests)==3
write('x86-reduced-observations',initial)
table('x86-reduced-rechecks',retests[1:])
small=[v for v in small if v not in retests[1:]]
assert len(small)==4;table('x86-reduced',small)
assert {(r['client'],r['firmware'])for r in small}=={(c,f)for c in ('p2s','pws')for f in ('ow24','ow25')}
print('RAM test runs',len(small),'checks',sum(r['checks']for r in small))
