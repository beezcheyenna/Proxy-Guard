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

rows=[];tb=[];alerts=[]
for r,d,m in campaign('regression',False):
 if r['test']!='clock_fault':continue
 v=read(d/'fault/complete.json')
 assert v['ok'] and v['clock_restored'] and v['original_configuration_restored'] and not v.get('cleanup_error')
 assert r['exit']=='0' and r['passed']=='True' and len(v['checks'])==36
 assert any('rollback restores complete' in t for t in v['checks'])
assert not alerts
for group in ('clockCheck','clockRepeat','scheduleFinal','outageFinal','scheduleHold','setupRoundOne','setupFinal','setupExtended','matrixStatus','switchReplay'):
 for r,d,m in campaign(group,group!='matrixStatus'):
  if r['job']=='matrixStatus/000':
   assert r['passed']=='False' and r['firmware']=='ow24' and not m['ok']
   first=read(d/'pg-acceptance/candidate8-matrix/complete.json')
   assert not first['ok']and [v['case']for v in first['cases']if not v['ok']]==['oct']
   assert m['tester_sha256']==sha(w/'src/tests/native_final_matrix.py')
   assert set(read(dest/'rerun-findings.json')[r['job']]['comparisons'].split())=={'switchReplay/000','switchReplay/001'}
   continue
  assert r['passed']=='True' and m['ok']
  test=r['test'];checks=0
  if test=='clock_fault':
   script='clock_fault'
   f=d/'fault/complete.json'
   v=read(f);assert v['ok'] and v['clock_restored'] and v['original_configuration_restored'] and 'cleanup_error' not in v
   checks=len(v['checks']);assert checks==36
   assert any('rollback restores complete' in t for t in v['checks'])
   times={e['label']:e for e in v['permits']}
   flow=[json.loads(t[t.index('{'):])for t in v['checks'] if '{"tcp4"' in t]
   assert all(set(x)=={'tcp4','tcp6','udp4','udp6'} and len(set(x.values()))==1 for x in flow)
   assert [x['tcp4']for x in flow]==[True,False,True,True,False,True,True,False,True,True]
   before=times['watcher active'];rev=times['active revocation']
   assert rev['remaining'] is None and 0<rev['end']-before['start']<before['remaining']
   for shift in ('-600','600'):
    init=times['before '+shift];after=times['after '+shift];near=times['near expiry '+shift];end=times['expiry '+shift]
    elapsed=end['end']-init['start']
    assert elapsed>=init['remaining']-1 and elapsed<=init['remaining']+4
    assert near['remaining'] is not None and end['remaining'] is None and abs(after['remaining']-init['remaining'])<=1
    tb.append(dict(job=r['job'],firmware=r['firmware'],client=m['combo'],wall_shift_s=shift,original_s=init['remaining'],after_s=after['remaining'],expiry_s=round(elapsed,3),active_revoke_s=round(rev['end']-before['start'],3),blocked_paths=4,recovered_paths=4,rollback=True))
  elif group.startswith('setup'):
   script='setup';f=d/'native-setup.json';v=read(f)
   assert v['ok'] and v['round']==(1 if group=='setupRoundOne' else 2)
   checks=len(v['checks']);assert checks==(40 if v['round']==1 else 42)
   assert 'old trial reports conflict' in str(v['checks']) and 'newer off and unrelated option'in str(v['checks'])
  elif group in ('matrixStatus','switchReplay'):
   script='final_matrix';f=d/'pg-acceptance/candidate8-matrix/complete.json'
   v=read(f);assert v['ok']and len(v['cases'])==2 and {c['case'] for c in v['cases']}=={'ocr','oct'}
   for c in v['cases']:
    result=read(f.parent/c['case']/'complete.json')
    assert c['ok'] and result['ok'] and c['checks']==len(result['checks']) and result['process_rc']==0
    checks+=c['checks']
  else:
   script='schedule_client';f=d/'test.log';text=f.read_text()
   checks=len(re.findall('^PASS ',text,re.M));assert checks==(14 if group=='scheduleHold'else 9)
   routes=re.findall(r'actual forwarding expected (True|False): \[([^\]]+)\]',text)
   assert [v for v,fl in routes]==(['True','False','True']if group=='scheduleFinal'else['True','False','False','True'])
   for v,fl in routes:assert fl.split(', ')==[v]*4
   if group=='scheduleHold':
    assert 'timed API block remains independently effective' in text and 'caller withdraws the same active request'in text
    assert read(d/'schedule-end-events.json')[-1]['event']=='fast_schedule_sensitive'
   if group=='outageFinal':assert 'newly lost SOCKS path' in text and 'after the fault clears'in text
  scriptfile='tests/native_'+script+'.py'
  assert m['tester_sha256']==sha(w/'src'/scriptfile)
  rows.append(dict(job=r['job'],firmware=r['firmware'],checks=checks,verified=True,source=scriptfile,sha256=m['tester_sha256'],result_sha256=sha(f)))
if not os.getenv('INTERIM'):
 assert len(rows)==21 and len(tb)==12
 assert {(z['job'],z['firmware'])for z in rows if z['source']=='tests/native_final_matrix.py'}=={('matrixStatus/001','ow25'),('switchReplay/000','ow24'),('switchReplay/001','ow24')}
 table('clock-checks',tb);table('confirmed-retests',rows);save('rejected-clock-results',alerts)
print('rows',len(rows),'clock shifts',len(tb),'assertions',sum(r['checks']for r in rows))
