if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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

dev=os.environ.get('INTERIM')=='1'
if not dev:
 entries={r['job']:r for r in csvs('cases')}
def artifacts(key,expect):
 series,index=key.split('/')
 if dev:
  src=o/'campaigns'/series/'progress.json'
  rows=read(src)
  if key=='compat/000' and not (o/'admission-batch/merged').exists():rows=read(o/'admission-batch/queue.json')
  st=next(r for r in rows if r['index']==int(index)and r.get('series',series)==series)
  assert st['state']==('passed' if expect else 'review')
  root=o/'runs'/st['ref']
 else:
  rec=entries[key]
  root=o/'runs'/rec['run']
  assert (rec['passed']=='True')==expect and sha(root/'manifest.json')==rec['manifest_sha256']
 m=read(root/'manifest.json')
 assert m['ok']==expect and m['stopped'] and m['powered_off'] and m['kvm']['enabled']
 assert m['test_rc']==(0 if expect else 1)
 return m,root/'evidence'
timeproof=[]
for j,key in enumerate(['boundary/001','pending25Fix/000','pending25Fix/001']):
 m,e=artifacts(key,bool(j))
 assert [m[k]for k in ('fw','test','combo','mode')]==['ow25','native016_pending','pws','public']
 lines=(e/'test.log').read_text().splitlines()
 pauses=[json.loads(x[x.index('{"status":'):])['status']for x in lines if x.startswith('PASS paused worker:')]
 assert len(pauses)==(2 if j else 1)
 before=pauses[0]
 assert before.get('interface_waiting') and before['enforcement']=='unverified' and before['phase']=='waiting_interface'
 if j:
  after=pauses[1]
  assert 'ALL PENDING POLICY AND REAL NETIFD CASES PASSED'in lines
 else:
  import ast
  assert lines[-1].startswith('AssertionError: ') and any('native016_pending.py", line 56'in l for l in lines)
  assert "s['updated_uptime']>before" in (e/'legacy/executed.py').read_text().splitlines()[55]
  after=ast.literal_eval(lines[-1].split(': ',1)[1])
 assert after.get('interface_waiting') is False and after['firewall_present'] and after['enforcement']=='blocked' and after['phase']=='starting',after.get('interface_waiting')
 assert (after['updated_uptime']>before['updated_uptime'])==bool(j)
 if not j:assert after['updated_uptime']==before['updated_uptime']==68 and after['stale']
 traffic=lines.count('PASS fresh IPv4/IPv6 TCP/UDP actual forwarding expected True: [True, True, True, True]')
 assert traffic==(2 if j else 1)
 timeproof.append(dict(job=key,passed=bool(j),first_uptime=before['updated_uptime'],next_uptime=after['updated_uptime'],interface_waiting=after['interface_waiting'],firewall=after['firewall_present'],enforcement=after['enforcement'],phase=after['phase'],stale=after['stale'],forwarding_checks=traffic*4,executed_sha256=sha(e/'legacy/executed.py'),media_sha256=m['extra_sha'],log_sha256=sha(e/'test.log')))
assert all(len({r[k]for r in timeproof})==1 for k in ('executed_sha256','media_sha256'))
print('clock',[(r['first_uptime'],r['next_uptime'])for r in timeproof])

def review_stop(jobs,fw):
 hpt=[]
 for j,key in enumerate(jobs):
  m,e=artifacts(key,bool(j))
  assert [m[k]for k in ('fw','test','combo','mode')]==[fw,'client_pair','hpt','public']
  t=e/'client-pair'
  c=read(e/'native-client-pair-result.json')
  assert c['ok']==bool(j) and c['case']=='hpt' and c['mode_order']==['public','web']
  reset=[json.loads(l)for l in(t/'reset/checks.jsonl').read_text().splitlines()]
  ready=[v for v in reset if v['barriers']['ready']]
  assert ready and all(v['barriers']['status']['enforcement']=='off' and not v['barriers']['problems'] for v in ready)
  pub=read(t/'public/integration.json')
  assert pub['ok']==bool(j) and pub['checks'][27]=='60 seconds of stable monitoring returns to normal mode'
  if not j:
   err="Command '('/etc/init.d/homeproxy', 'stop')' returned non-zero exit status 1."
   assert err in pub['error'] and err in (t/'public/guest.log').read_text()
   assert len(pub['checks'])==28 and c['reset']['status']=='failed'
   assert len(ready)==86 and all(v['fixture'].get('profile_available') is False for v in ready)
   view=read(t/'public/pg-runtime71.json')
   assert view['client_log'].strip().endswith('[DAEMON] Service stopped.') and 'sing-box' not in view['processes']
   assert '1790927939~fadaa67' in (e/'client-install.log').read_text()
   web=0
  else:
   assert c['reset']['status']=='verified' and ready[-1]['fixture']['ready']
   for mode in c['mode_order']:
    result=read(t/mode/'integration.json')
    assert result['ok'] and len(result['checks'])==33
    items=result['checks']
    assert items[28]=='native client stop revokes access'and 'native client stop blocks new TCP/UDP IPv4/IPv6 flows ' in items[29]
    assert 'native client restart restores TCP/UDP IPv4/IPv6 forwarding ' in items[31]
    for index,expect in ((29,False),(31,True)):
     assert json.loads(items[index][items[index].index('{'):])=={k:expect for k in ['tcp4','tcp6','udp4','udp6']}
   web=len(result['checks'])
  hpt.append(dict(job=key,passed=bool(j),completed_public=len(pub['checks']),completed_web=web,reset=c['reset']['status'],off_observations=len(ready),guard_sha256=c['native_script_sha256'],wrapper_sha256=c['wrapper_sha256'],log_sha256=sha(t/'public/guest.log'),reset_sha256=sha(t/'reset/checks.jsonl')))
 assert all(len({r[k]for r in hpt})==1 for k in ('guard_sha256','wrapper_sha256'))
 print('homeproxy',[(r['completed_public'],r['completed_web'])for r in hpt])
 return hpt
hpt=review_stop(['compat/000','clientRetryHpt/000','clientRetryHpt/001'],'im24')
hpt25=review_stop(['compat/001','clientRetryIs25Hpt/000','clientRetryIs25Hpt/001'],'is25')
if not dev:
 table('netifd-clock-resolution',timeproof)
 table('homeproxy-stop-review',hpt)
 table('homeproxy-stop-is25',hpt25)
