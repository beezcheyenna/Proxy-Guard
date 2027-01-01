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

import itertools
from statistics import median
rows=[]
def ms(tm):return round(tm*1000,3)
def stats(seq):
 gaps=[b[1]-a[1]for a,b in zip(seq,seq[1:])]
 assert all(v>0 for v in gaps)
 return dict(samples=len(seq),max_gap_ms=ms(max(gaps)),p99_gap_ms=ms(sorted(gaps)[int(.99*len(gaps))]),gaps_1s=sum(g>=1 for g in gaps),median_compute_ms=ms(median(a[2]for a in seq)),peak_compute_ms=ms(max(a[2]for a in seq)),peak_process_ms=ms(max(a[3]for a in seq)))
for mode in ['absent','disabled']:
 d=o/'timing-twin'/mode
 ix=read(d/'index.json')
 assert mode==ix['mode'] and ix['cpu']==[12,13]and sha(w/'bin/pairedSample26.py')==ix['controller']
 vm=o/'timing-control'/ix['vm'];mf=read(vm/'manifest.json')
 assert mf['host_cpus']==ix['cpu'] and mf['control']==mode and mf['ok']and mf['powered_off']and not mf['status']
 assert ix['vmManifestSha256']==sha(vm/'manifest.json')and ix['hostTicksSha256']==sha(d/'ticks.jsonl')
 vs=read(vm/'summary.json')
 vf=vm/'evidence/ticks.jsonl'
 assert vs['ticks']==sha(vf)
 vt=[json.loads(z)for z in vf.read_bytes().splitlines()]
 st,en=mf['sample_start'],mf['sample_end']
 ht=[v for v in map(json.loads,(d/'ticks.jsonl').read_bytes().splitlines()) if st<=v[0]<=en]
 assert len(ht)>5000 and len(vt)>2000 and en-st>600
 hs=stats(ht);gs=stats(vt)
 assert gs['gaps_1s']==vs['gaps_over_second']
 paired=[]
 for a,b in zip(vt,vt[1:]):
  if b[1]-a[1]<1:continue
  lo=st+a[1]-vt[0][1];hi=en-(vt[-1][1]-b[1]);part=[q for q in ht if lo-.25<=q[0]<=hi+.25]
  assert len(part)>0
  paired.append((ms(b[1]-a[1]),max((ms(y[1]-x[1])for x,y in zip(part,part[1:])),default=0)))
 r=dict(mode=mode,cpu_list='12 13',vm=ix['vm'],duration_s=round(en-st,3),**{'parent_'+k:v for k,v in hs.items()},**{'guest_'+k:v for k,v in gs.items()},guest_gaps_1s_parent_simultaneous_max_ms=max([v for g,v in paired]or[0]),peak_parent_wait_ms=round(max(y[5]-x[5]for x,y in zip(ht,ht[1:]))/1e6,3),parent_sha256=ix['hostTicksSha256'],guest_sha256=vs['ticks'],index_sha256=sha(d/'index.json'))
 print(mode,'parent max gap ms',hs['max_gap_ms'],'guest',gs['max_gap_ms'],'gaps >=1s',hs['gaps_1s'],gs['gaps_1s'])
 rows.append(r)
table('control-paired-ticks',rows)
save('control-paired-summary',dict(pairs=len(rows),interval_ms=100,guest_gaps_ge_1s=sum(z['guest_gaps_1s'] for z in rows),parent_gaps_ge_1s=sum(z['parent_gaps_1s']for z in rows),sample_interval='During the guest test payload only',scope='Runtime control on the Linux VM host and nested KVM VM. Each performs the same integer-addition loop, on the same allowed pair of logical CPUs. Guest samples include additional guest bookkeeping once per second. Process times use local OS accounting. This does not identify or change the outer hypervisor.'))
