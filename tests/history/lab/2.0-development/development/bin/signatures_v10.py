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
import statistics as st
p=w/'build'/('runtime-signatures-'+o.name);c=read(p/'corpus.json')
inputs=list(map(P,(p/'inputs').read_text().strip().splitlines()))
assert len(set(inputs))==c['objects'] and all(o in v.parents for v in inputs)
assert hashlib.sha256(''.join(sorted(sha(t)for t in inputs)).encode()).hexdigest()==c['digest']
records=[];micro=[]
for f in sorted(p.glob('*.log')):
 s=f.read_text()
 v=list(map(int,re.search('PASS ([0-9]+) live payloads ([0-9]+) identical outputs ([0-9]+) encoded bytes',s).groups()))
 assert v[0]==c['objects'] and v[1]==2*v[0]
 records.append(dict(abi=f.stem,real_samples=v[0],comparisons=v[1],serialized_bytes=v[2],sha256=sha(f)))
 if 'x86_64' in f.stem:
  iters=[list(map(float,l.split()[2:])) for l in s.splitlines() if l.startswith('CPU ')]
  assert len(iters)==6
  before=st.median(i[0]for i in iters);after=st.median(i[1]for i in iters)
  micro.append(dict(abi=f.stem,cycles=6,repetitions_per_cycle=16,lua_cpu_s=before,native_cpu_s=after,reduction_pct=round(100*(1-after/before),2),retained_lua_KiB=max(i[3]-i[2]for i in iters),samples=iters))
assert len(records)==10 and len(micro)==2
write('signature-comparison',dict(dataset=c,checks=records,microbenchmarks=micro,script_sha256=sha(w/'opt/proto/runtimecheck.lua'),scope='CPU time for policy serialization in the SDK Lua runtime'))
print('signatures',sum(t['comparisons']for t in records),'median CPU savings',[t['reduction_pct'] for t in micro])
