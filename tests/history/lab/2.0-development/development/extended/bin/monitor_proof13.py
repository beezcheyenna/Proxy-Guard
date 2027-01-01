if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import collections
source=o/'monitor-memory';rows=[];win=[];matrix=[]
for fw in ['ow24','ow25']:
 def get(key,positive=True):
  candidates=list(((P(os.environ['PRIOR'])/'artifacts/v10/monitor-memory') if key=='a' else source).glob(fw+'-memorytest'+key+'-*'));assert len(candidates)==1
  a=candidates[0]
  m=read(a/'manifest.json')
  assert m['powered_off'] and m['stopped'] and m['kvm']['enabled']and m['status']==0 and not any(m.get(k)for k in ['export_error','capture_error','end_error'])
  assert bool(m['ok'])==positive
  d=a/'evidence'
  assert sha(d/'study.py')==m['driver']
  if 'candidate'in m:
   assert m['candidate']==sha(d/'pg')==sha(w/'builds'/('C-'+fw[-2:]+'-x86_64')/'stripped/proxy-guard-core')
  return m,d
 a,ad=get('a',False);assert 'Resource busy' in (ad/'study.log').read_text()
 b,bd=get('b')
 c,cd=get('c')
 for sample,folder,kinds in [(b,bd,['stock','numeric','json']),(c,cd,['stock','native'])]:
  r=read(folder/'study.json');assert len(r)==len(kinds)*17
  for label in kinds:
   pts=[x for x in r if x['name']==label]
   assert len(pts)==17 and pts[-2]['iterations']==pts[-1]['iterations']==12000 and pts[-1]['bytes']==pts[-2]['bytes']
   assert (folder/('monitor-'+label+'.err')).stat().st_size==0
   text=folder/('monitor-'+label+'.txt')
   assert text.stat().st_size==pts[-1]['bytes']
   for x in pts:win.append(dict(firmware=fw,run=sample['id'],**x))
  if sample is c:
   native=(folder/'monitor-native.txt').read_text().splitlines()
   stock=(folder/'monitor-stock.txt').read_text().splitlines()
   events=[l.split()for l in stock if not l.startswith('#')]
   assert len(stock)==25199
   assert len(native)==len(events)==23999 and collections.Counter(e[0]for e in events)=={'add':12000,'delete':11999}
   assert all('add '+' '.join(old[1:5])==received for old,received in zip(events,native))
   bp=[v for v in r if v['name']=='stock'];np=[v for v in r if v['name']=='native']
   assert len({p['RssAnon']for p in np})==1
   rows.append(dict(firmware=fw,stock_rss_start_KiB=bp[0]['VmRSS'],stock_rss_end_KiB=bp[-1]['VmRSS'],stock_anon_growth_KiB=bp[-1]['RssAnon']-bp[0]['RssAnon'],native_rss_start_KiB=np[0]['VmRSS'],native_rss_end_KiB=np[-1]['VmRSS'],native_anon_KiB=np[0]['RssAnon'],native_anon_growth_KiB=np[-1]['RssAnon']-np[0]['RssAnon'],add=12000,delete=11999,matched=len(native),run=sample['id'],binary_sha256=sample['candidate'],stock_sha256=sha(folder/'monitor-stock.txt'),native_sha256=sha(folder/'monitor-native.txt'),data_sha256=sha(folder/'study.json'),initial_attempt=a['id'],initial_cause='historical harness check on a pre-optimization build, busy key repeated in a single batch',initial_log_sha256=sha(ad/'study.log')))
 d,dd=get('d')
 mixed=read(dd/'mixed.json')
 assert all(mixed[k] for k in ['foreign_ignored','flush_seen','queue_overflow_observed','overflow_closed'])
 for k in ('passwall-passwall','passwall2-passwall2','passwall-proxy_guard_path','passwall2-proxy_guard_path'):
  assert len(mixed[k])==6
  for kind,n in mixed[k].items():
   assert n>=(1 if 'hook changed'in kind else 2)
   matrix.append(dict(firmware=fw,consumer=k,object=kind,seen=n,other_traffic_ignored=True,flush_seen=True,overflow_detected=True,closed_on_loss=True,run=d['id'],raw_sha256=sha(dd/'mixed.json')))
table('monitor-comparison',rows);table('monitor-memory-samples',win);table('monitor-changes',matrix)
assert len(rows)==2 and len(matrix)==48 and len(win)==170
print('authenticated release binary matched',sum(t['matched']for t in rows),'kernel event keys,',len(matrix),'mixed monitor checks')
