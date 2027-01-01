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

assert sha(w/'stability/h04guard.py')=='4d13f809483568f93919d770694976fa4a4a975eb272e3c1f4d95447b8a47881'
assert sha(w/'stability/pw.py')=='e4247e1162b939d808da4931ded7623cbfe04439bc6507d31a595d8447de2162'
kernel=next((w/'build/wake/extracted/boot').glob('vmlinuz-*'))
initial=read(o/'campaigns/wake2/progress.json')
assert len(initial)==18
allruns=[];follow=[];verified=set()
for r in initial:
 assert r['state']=='review' and not r['ref']
 f=P(r['log']);assert 'FileNotFoundError' in f.read_text() and "/verified17/stability'"in f.read_text()
 key='wake2/%03d'%r['index']
 allruns.append(dict(job=key,original=key,run='',state='controller stopped before guest launch',firmware=r['args'][0],test=r['args'][1],evidence_sha256=sha(f)))
for f in sorted((o/'campaigns').glob('*/progress.json')):
 for r in read(f):
  key=r.get('source_job')or ''
  if not key.startswith('wake2/'):continue
  idx=int(key.split('/')[1]);rq=initial[idx]
  assert rq['args']==r['args']and r['driver']==rq['driver']=='guard'
  if r['state'] in ('queued','running'):continue
  job=f.parent.name+'/%03d'%r['index'];ref=r.get('ref')
  meta=o/'stability'/ref/'manifest.json' if ref else None
  allruns.append(dict(job=job,original=key,run=ref or '',state=r['state'],firmware=r['args'][0],test=r['args'][1],evidence_sha256=sha(meta or P(r['log']))))
  if r['state']!='passed':continue
  assert key not in verified;verified.add(key)
  fw,tag,*opts=r['args'];flags=dict(u.split('=',1)for u in opts)
  m=read(meta);base=meta.parent;e=base/'evidence'
  assert m['fw']==fw and m['scenario']==tag and m['ok']and m['kvm']['enabled']and m['powered_off']and m['stopped']and m['status']==0
  assert m['kernel_hash']==sha(kernel) and m['initrd_sha256']==sha(w/'build/wake/lab.cpio.gz')
  assert m['test_sha256']==sha(w/'stability/h04guard.py')==sha(e/'driver.py')
  assert sha(e/'native_guarded_suspend.py')==sha(w/'src/tests/native_guarded_suspend.py')
  assert m['base_sha256']==sha(P(os.environ['v'])/'prepared'/(fw+'-wakebase.qcow2'))
  assert m['before_rc']==m['scenario_rc']==0
  order=read(e/'summary.json');x=order['result']
  assert order['fw']==fw and order['label']==flags['label'] and order['finished']
  assert x['suspended']==(flags['label']in ('hook','managed','pm'))
  clocks=[json.loads(l) for l in (base/'wake.jsonl').read_text().splitlines()]if (base/'wake.jsonl').exists()else []
  assert len(clocks)==int(x['suspended']) and all(r['status']['status']=='suspended' and not r['status']['running'] and r['response']=={} and r['woken']-r['t']>=float(flags['sleep'])for r in clocks)
  pre=read(e/'prewire.json');post=read(e/'postwire.json')
  assert set(pre)==set(post)
  uplink=[k for k in post if k.startswith('pgwan1_')]
  assert len(uplink)==4 and not any(post[k]or pre[k]for k in uplink)
  assert all(pre['lo_'+k.split('_',1)[1]]>0 for k in uplink)
  follow.append(dict(original=key,verified_job=job,run=ref,firmware=fw,test=tag,suspended=x['suspended'],configured_interval_s=flags['sleep'],guest_sleep_s=round(x['slept'],6),guest_qmp_events=len(clocks),direct_arrivals=sum(post[k]for k in uplink),real_traffic_after_recheck=True,guest_kernel=m['alternate_kernel'],kernel_sha256=m['kernel_hash'],precondition_mounted=True,manifest_sha256=sha(meta),timing_sha256=sha(e/'summary.json'),counter_sha256=sha(e/'postwire.json')))
if follow:table('suspend-rechecks',follow)
table('suspend-attempts',allruns)
print('suspend checks',len(follow),'suspend events',sum(r['guest_qmp_events']for r in follow),'initial preboot stops',len(initial),'attempts',len(allruns))
if not os.getenv('INTERIM'):
 assert len(follow)==len(verified)==18 and sum(r['guest_qmp_events']for r in follow)==10
 save('suspend-summary',dict(verified_profiles=18,qmp_wake_events=10,cancel_or_error_controls=8,initial_launcher_failures=18,source_driver_sha256=sha(w/'stability/h04guard.py'),direct_arrivals=0,scope='OpenWrt 24 and 25 installations use an isolated QEMU machine with a substitute Ubuntu kernel that supports S3. Missing lab helper files were restored after the initial launch attempts stopped without booting a guest. All verified attempts use the delivery payload. No host suspend and no physical-device test.'))
