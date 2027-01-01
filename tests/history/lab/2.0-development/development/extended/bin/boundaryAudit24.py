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



p=w/'src/package/root/usr/lib/proxy-guard/extensions.lua'
c=w.parent/'fresh17/src/package/root/usr/lib/proxy-guard/extensions.lua'
test=w/'src/tests/heartbeat_api_test.lua'
sweep=w/'tmp/heartbeat-boundary22/sweep.lua'
hashes=dict(worker=sha(p),control=sha(c),tester_sha256=sha(test),sweep_sha256=sha(sweep))
assert hashes['worker']=='1cbffa09147432742d8447c31e0b3b8c49a1ce5917e74cfb54241d0807323989'and hashes['control']=='f977db65b7d9a68dc76d8df7553b643b775a92b2505ca4ea40772488c4ee75e0'
assert hashes['sweep_sha256']=='29571b4b61bb36af3cb84ceab7f7ae2358af714f0a0709c42f8fa1b5ef1d9198'
results=[]
for r in read(o/'campaigns/boundaryCheck24/progress.json'):
 if r['state']in ('running','queued')and os.getenv('INTERIM'):continue
 f=o/'runs'/r['ref'];m=read(f/'manifest.json')
 assert r['rc']==0 and r['state']=='passed'and m['fw']==r['args'][0] and m['id']==r['ref'] and m['ok'] and m['stopped'] and m['powered_off']
 assert m['kvm']['enabled'] and m['status']==m['test_rc']==m['integrity_rc']==0 and m['test']=='heartbeat_boundary'
 assert not any(m.get(k)for k in ('capture_error','error','export_error','end_error'))
 assert all(v==m[k]for k,v in hashes.items())and m['command'][m['command'].index('-nic')+1]=='none'
 out=f/'evidence/test.log';s=out.read_text()
 assert 'PASS 46 heartbeat and API policy assertions' in s and '/usr/lib/proxy-guard/extensions.lua: OK'in s
 assert 'PASS previous checks=151 live=26 false_resets=125 deferred=0'in s
 assert 'PASS installed checks=151 live=26 false_resets=0 deferred=125'in s and 'Traceback'not in s
 assert m['completion_test']==sha(w/'bin/workerSweep24.lua') and m['completion_worker']==sha(w/'src/package/root/usr/lib/proxy-guard/worker.lua')
 assert '/usr/lib/proxy-guard/worker.lua: OK'in s
 checks={(k,r):int(count)for k,r,count in re.findall(r'^(normal|after_read|edit|trip|restart|delay|failed)\s+(\w+)\s+(\d+)$',s,re.M)}
 assert sum(checks.values())==1050 and not checks.get(('edit','fast_missing'))
 assert checks['normal','fast_missing']==150 and checks['after_read','fast_missing']==150 and checks['failed','heartbeat_changed']==150
 assert all(checks[k,'fast_changed']==150 for k in ['trip','restart','delay'])
 results.append(dict(completion_points=sum(checks.values()),discarded_rounds=300,run=m['id'],firmware=m['fw'],fresh=26,expired_during_read=125,old_resets=125,unexpected_new_resets=0,new_deferrals=125,assertions=46,output_sha256=sha(out),manifest_sha256=sha(f/'manifest.json')))
print('boundary comparisons',len(results),'firmwares',len(results)*151,'age points')
if os.getenv('INTERIM'):sys.exit()
assert len(results)==6 and {r['firmware']for r in results}=={'ow24','ow25','im24','im25','is24','is25'}
table('heartbeat-boundary',results)
save('heartbeat-boundary-scope',dict(**hashes,completion_checks=sum(x['completion_points']for x in results),age_seconds=[3.75,5.25],interval_seconds=.01,distinct_points=151,older_resets_per_guest=125,installed_resets_per_guest=0,old_permit_extension_on_deferral=False,scope='The installed Lua worker is exercised in each isolated firmware with an in-memory monitor, clock, successful transport and gate. The first snapshot is live. Its age during validation varies by 10 ms. These checks reproduce a state transition and do not attribute a particular historical incident to it.'))
