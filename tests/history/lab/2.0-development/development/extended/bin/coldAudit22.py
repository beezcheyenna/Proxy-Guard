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



base=o/'campaigns'
original=read(base/'cold/progress.json')
assert len(original)==12 and set((r['args'][0],r['args'][3])for r in original)==set(itertools.product(['ow24','ow25','is24','is25','im24','im25'],['public','web']))
repeats=collections.defaultdict(list)
for path in sorted(base.glob('*/progress.json')):
 for r in read(path):
  if r.get('source_job','').startswith('cold/')and r['state']=='passed':repeats[r['source_job']].append(r)
checked=[]
channels=set(('tcp4','udp4','tcp6','udp6'))
for trial in original:
 key='cold/%03d'%trial['index']
 if trial['state']=='passed':v=trial
 elif repeats[key]:
  v=repeats[key][0]
  assert trial['state']=='review'and v['args']==trial['args']and v['start']>trial['end']
 else:continue
 d=o/'runs'/v['ref'];e=d/'evidence';m=read(d/'manifest.json')
 b=o/'runs'/m['prior'];prev=read(b/'manifest.json')
 fw,test,client,mode=trial['args']
 assert test=='cold_boot'and client=='pwx' and m['prior_sha'] and m['phase']=='verified'
 for s in (m,prev):
  assert s['ok']and s['stopped']and s['status']==0 and s['powered_off']and s['kvm']['enabled']and s['fw']==fw and not s.get('test_rc')
  assert s['combo']==client and s['mode']==mode
 initial=e/'preboot/complete.json';final=e/'postboot/complete.json'
 assert sha(initial)==sha(b/'evidence/preboot/complete.json')
 pre=read(initial);done=read(final);cold=done['cold']
 assert pre['ok']and done['ok']and done['no_manual_service_refresh']and len(done['checks'])>=10
 assert set(done['recovered_paths'])==channels and all(done['recovered_paths'].values())
 assert set(cold['arrivals'])==channels==set(cold['pump'])and not any(cold['arrivals'].values())
 assert all(t['attempts']>1 and t['responses']==0 and t['first_response_uptime']==None for t in cold['pump'].values())
 events=[json.loads(line)for line in cold['events'].splitlines()if line.strip()]
 lan=[x for x in events if x['lan_addresses'].strip() and x['lan_addresses'].strip()!='[]']
 active=[x for x in events if x['guard_table']]
 assert lan and active and active[0]['uptime']<=lan[0]['uptime'] and lan[0]['guard_table']
 allowed=[s for s in done['states'] if s['enforcement']=='allowing' and s['phase']=='normal' and s.get('stable',0)>=60]
 assert allowed
 checked.append(dict(job=key,firmware=fw,mode=mode,run=d.name,preparation=b.name,repeated=trial['state']!='passed',checks=len(done['checks']),attempts=sum(t['attempts']for t in cold['pump'].values()),arrivals=0,replies=0,guard_seen_s=active[0]['uptime'],lan_seen_s=lan[0]['uptime'],normal_seen_s=allowed[0]['uptime'],recovered_channels=4,pre_sha256=sha(initial),post_sha256=sha(final),manifest_sha256=sha(d/'manifest.json')))
if checked:table('cold-boot',checked)
print('cold boot',len(checked),'of 12 attempts',sum(r['attempts']for r in checked))
if not os.getenv('INTERIM'):
 assert len(checked)==12
 save('cold-boot-summary',dict(cases=len(checked),retested=sum(x['repeated']for x in checked),early_attempts=sum(x['attempts']for x in checked),early_arrivals=0,early_replies=0,recovered_channels=sum(x['recovered_channels']for x in checked),protocols=sorted(channels)))
