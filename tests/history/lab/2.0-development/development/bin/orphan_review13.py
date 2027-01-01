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

partial=os.getenv('INTERIM')
rows=[];counts={}
for name in ('orphanProof','boundary'):
 for r,e,m in campaign(name,False):
  if m.get('test')!='vm_off_lock015':continue
  assert r['passed']=='True' and r['firmware']==m['fw']=='ow24'and m['combo']=='pws'
  assert m['ok']and m['kvm']['enabled']and m['status']==0 and m['stopped']and m['powered_off']
  assert [v.split('/')[-1]for v in m['command']if 'driver-'in v]==['driver-24-v13b.raw']
  assert "h.cmd((h.root/'tests/orphan_fixture.sh').read_text())"in(e/'legacy/executed.py').read_text()
  result=e/'legacy/logs/off-hang-final015-results.json';actual=read(result)
  assert 'PASS legacy VM assertions vm_off_lock015 8' in (e/'test.log').read_text()
  assert len(actual)==8 and [q['case'].split()[0]for q in actual[1::2]]==['procd','procd','explicit','reinstall']
  assert [q['case'].split()[0]for q in actual[::2]]==['http_apply','reload','stop','uninstall']
  for q in actual[::2]:
   assert 'real orphaned Lua lock owner; unrelated process survives' in q['case']
   key=q['case'].split()[0];state=q['status']
   assert q['traffic']==[key!='stop']*4 and 0<q['seconds']<20
   if key=='uninstall':assert state['uninstalled']
   else:assert state['enforcement']==('blocked' if key=='stop'else'off') and state['firewall_present']==(key=='stop')
   rows.append(dict(job=r['job'],action=key,seconds=q['seconds'],run=m['id'],correct_status=True,unrelated_process_survived=True,tcp_udp_v4_v6=True,results_sha256=sha(result)))
  counts[name]=counts.get(name,0)+1
if not partial:
 assert counts==dict(orphanProof=3,boundary=1)
 table('orphan-lock-recovery',rows)
print('actual paused lock holders',len(rows),'slowest',max(t['seconds'] for t in rows))
