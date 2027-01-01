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


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

rows=[];summaries=[];missed=[]
for pat in ('runs/is24-client_pair-nkr-*','x86-reduced/*-reduced-client_pair-*','runs/is24-client_guard-nkr-public-*','x86-reduced/*-reduced-client_guard-p2s-web-*'):
 for directory in sorted(o.glob(pat)):
  m=read(directory/'manifest.json');tag=m['id'];e=directory/'evidence'
  assert m['stopped']and m['powered_off']and m['status']==0 and m['kvm']['enabled']
  assert m['command'][m['command'].index('-nic')+1]=='none'
  cpu=int(m['command'][m['command'].index('-smp')+1]);mem=int(m['command'][m['command'].index('-m')+1])
  pair=m['test']=='client_pair'
  if not pair:finished(m)
  client=m['combo'];fw=m['fw']
  assert (cpu,mem)==((1,256)if fw.startswith('ow')else (2,1280))
  warnings=(e/'low-guest-errors.log').read_text().splitlines() if not pair else []
  if warnings:assert all('invalid number'in s for s in warnings)
  for mode in (['public','web']if pair else [m['mode']]):
   path=e/'client-pair'/mode if pair else e
   result=path/('integration.json' if pair else 'pg-integration-result.json')
   h=path/'pg-native-status-history.jsonl'
   data=[json.loads(s)for s in h.read_text().splitlines()]
   q=read(result)
   gap=max(y['observed_monotonic']-x['observed_monotonic']for x,y in zip(data,data[1:]))
   problem=q.get('error','').split(':')[0][:80]if not q['ok']else''
   log=(e/'system.log').read_text(errors='replace')
   clocks=[int(z)/1e6 for z in re.findall(r'Long readout interval, skipping watchdog check: cs_nsec: (\d+)',log)]
   record=dict(firmware=fw,client=client,mode=mode,cpu=cpu,ram_MiB=mem,run=tag,paired=pair,trial_ok=m['ok'],passed=q['ok'],assertions=len(q['checks']),failed_assertion=problem,observed_status_gap_s=round(gap,3),max_kernel_clock_interval_ms_in_whole_run=round(max(clocks),2)if clocks else '',extra_sampler_load=bool(warnings),result_sha256=sha(result),history_sha256=sha(h))
   rows.append(record)
   if not q['ok']:missed.append(record)
   if not pair:
    assert q['ok'] and len(q['checks'])>=33 and 'PASS COMPLETE_REAL_CLIENT_INTEGRATION '+client in (e/'test.log').read_text()
    g=e/'low-guest-samples.log'
    values=[x.split() for x in g.read_text().splitlines()]
    s=directory/('threads-host.jsonl' if fw=='ow25'else'host-scheduling.jsonl')
    t=list(map(json.loads,s.read_text().splitlines()))
    summaries.append(dict(firmware=fw,case=client,mode=mode,run=tag,extra_sampler_load=bool(warnings),samples=len(values),min_available_kib=min(int(v[5])for v in values),longest_guest_sample_interval_s=round(max(float(y[0])-float(x[0])for x,y in zip(values,values[1:])),3),host_samples=len(t),longest_host_sample_interval_s=round(max(y[0]-x[0]for x,y in zip(t,t[1:]))/1e9,3),guest_instrumentation_sha256=sha(g),host_instrumentation_sha256=sha(s)))
assert len(missed)==4 and len(summaries)==2 and all(any(b['passed']and all(b[k]==r[k]for k in ('firmware','client','mode','cpu','ram_MiB')) for b in rows)for r in missed)
table('client-timing',rows)
table('client-recovery-diagnostics',summaries)
save('client-recovery',dict(attempted_modes=len(rows),observations_with_timeout=len(missed),outstanding_modes=0,diagnostic_guests=len(summaries),scope='The paired runs missed stable-observation deadlines. The original two public/website modes for Nikki passed on different attempts. PassWall2 in website mode and Nikki in public mode also passed in separate guests with their original assertions. BusyBox rejected the sampling helper fractional delay, imposing extra CPU load in those two isolated guests. These functional checks are excluded from performance estimates. Kernel clock gaps coincide with some failures. The source of each timing event is not established.'))
print('client timing',len(rows),'first or second misses',len(missed),'direct',len(summaries))
