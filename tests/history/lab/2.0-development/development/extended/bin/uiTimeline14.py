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

import subprocess as sp
reference='browser-delay-sample-378089'
reference_sha='8e724cbef035bc97d9301d5e078eb004f8f9650d80a92d8fdf5bc71d9528a9af'
def label(k):
 return {'allowing':'Internet access allowed','blocked':'Internet access blocked'}[k]
def word(e):return 'Status updates are delayed' in e['title']
rows=[];all_cases=[];rechecks=[];original=None
assert (o/'ui/runner.py').read_text().replace("bucket='ui';tag=","bucket='ui-delay-repeat';tag=").rstrip()==(w/'bin/repeatUI14.py').read_text().rstrip()
for bucket in ['ui','ui-cross','ui-delay-repeat']:
 for d in sorted((o/bucket).glob('browser-delay-*')):
  result=d/'evidence/ui.json'
  m=read(d/'manifest.json')
  if os.getenv('INTERIM') and not m.get('stopped'):continue
  r=read(o/bucket/m['router']/'manifest.json')
  assert m['result']=='done-0' and m['scenario']==r['scenario']=='delay'
  assert m['driver']==r['driver']and m['driver_hash']==r['driver_hash']
  assert all(mm['stopped']and mm['powered_off']and mm['ok']and mm['status']==0 and mm['kvm']['enabled']and mm['overlay_checked'] for mm in (m,r))
  after=bucket=='ui-delay-repeat'
  if after or d.name==reference:
   assert r['fw']=='ow24' and m['revision']=='delay'and r['revision']=='delay'
   raw=o/'ui'/m['driver'];assert sha(raw)==m['driver_hash']
   for file in ('ui.cjs','start.sh','local.py','labels.json','snap.py'):
    blob=sp.check_output(['debugfs','-R','cat /'+file,str(raw)],stderr=sp.DEVNULL)
    assert blob==(o/'ui/delay'/file).read_bytes()
   if after:
    assert original and original['end']<m['start'] and m['base']==original['base']
    rechecks.append(d.name)
   else:
    assert sha(result)==reference_sha
    original=m
  data=read(result)
  assert data['ok']and len(data['cases'])==6
  assert set(c['name']for c in data['cases'])=={'r16-'+s for s in ('direct-up','direct-down','down','up','repeat-up','repeat-down')}
  for case in data['cases']:
   name=case['name'];v=case['observed'];events=case['timeline'];start=case['from'];end=case['to']
   assert case['ok']and not case.get('failure') and all(not item['app'] for item in case['sessions'].values())
   assert v['recovered'] and v['from']==start!=end==v['to'] and events[-1]['title']==label(end)
   assert all(a['at']<=b['at']and a['ms']<=b['ms'] for a,b in zip(events,events[1:]))
   assert case['initialRuntime']['enforcement']==start and case['changedRuntime']['enforcement']==case['finalRuntime']['enforcement']==end
   standard=v['recovered'] and not v['repaint']and v['wrongFor']==0 and start!=end
   exception=(d.name==reference and name=='r16-repeat-up')
   assert bool(standard)!=bool(exception),(d.name,name,v)
   entry=dict(phase='repeat' if after else 'initial',firmware=r['fw'],scenario=name,run=d.name,router=m['router'],from_state=start,to_state=end,delayed=bool(case['held']),hold_ms=v['holdMs'],legacy_flag=bool(v['repaint']),legacy_wrong_ms=v['wrongFor'],recovered=v['recovered'],initial_event_before_capture_ms=None,warning_after_capture_ms=None,correct_after_release_ms=None,stale_repaints_after_release=None,warning_before_release=None,result_sha256=sha(result))
   if 'direct' in name:
    assert not case['held']and v['holdMs']==0 and not v['warning']and not v['repaint']
   else:
    intercept=case['captured']['ageStart'];verified=case['runtimeVerifiedAt'];released=case['releaseAt']
    assert intercept<verified<=released and released-intercept==v['holdMs']>=case['held']>=6000
    assert case['captured']['enforcement']==start and case['atRelease']['enforcement']==end
    assert v['warning'] and not case.get('interceptError')
    warnings=[x for x in events if intercept<=x['at']<=released and word(x)]
    assert warnings,(d.name,name)
    assert not [x for x in events if x['at']>warnings[0]['at'] and x['title']==label(start)]
    assert not [x for x in events if x['at']>=released and x['title']==label(start)]
    fresh=[x for x in events if x['at']>=released and x['title']==label(end)]
    assert fresh and 0<=fresh[0]['at']-released<13500
    entry.update(warning_before_release=True,warning_after_capture_ms=warnings[0]['at']-intercept,correct_after_release_ms=fresh[0]['at']-released,stale_repaints_after_release=0)
    if exception:
     warn=next(x for x in events if word(x))
     candidate=next(x for x in events if x['ms']>warn['ms']and x['title']==label(start))
     assert warn['at']<candidate['at']<intercept and intercept-candidate['at']==1093
     assert fresh[0]['at']-released==111 and v['wrongFor']==8607
     assert not [x for x in events if x['at']>=intercept and x['title']==label(start)]
     entry['initial_event_before_capture_ms']=intercept-candidate['at']
     print('initial flag',v['wrongFor'],'ms, pre-capture',intercept-candidate['at'],'ms, after release',fresh[0]['at']-released,'ms')
   all_cases.append(entry)
  print(bucket,d.name,'verified',len(data['cases']))
if os.getenv('INTERIM'):sys.exit(0)
assert len(rechecks)==2 and len(all_cases)==48
assert len({r['firmware']for r in all_cases})==6 and sum(r['legacy_flag']for r in all_cases)==1
assert sum(r['delayed']for r in all_cases)==32
assert len({v['run']for v in all_cases})==8
observed=[dict(firmware='ow24',group='delay',scenario='r16-repeat-up',browser_run=reference,prior_result_sha256=reference_sha,classification='earlier warning outside held-response window',first_redisplay_before_capture_ms=1093,repaint_after_release=False,correct_state_after_release_ms=111,verified_by=' '.join(rechecks))]
table('luci-initial',observed);table('delay-browser-observations',all_cases)
save('luci-delay-review',dict(runs=8,delayed=32,direct=16,verified_repeats=rechecks,first_run=reference,original_test_sha256=sha(o/'ui/delay/ui.cjs'),exception='The original summary looked for a state change after the first warning in the complete timeline. An earlier blocked display predated capture of the held response. The held response was followed only by the newly allowed state.',post_release_repaints=0,verified_rows=len(all_cases)))
