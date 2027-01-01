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


import ast
def verified_trials(group):
 assert group in ('shortPackets','longPair')
 history=[];byfw=collections.defaultdict(list)
 for f in sorted((o/'campaigns').glob(group+'*/progress.json')):
  series=f.parent.name
  assert series==group or re.fullmatch(group+'Again24r[0-9]+',series)
  for r in read(f):
   name=series+'/'+str(r['index']).zfill(3);fw=r['args'][0]
   assert r['args']==[fw,'steady_state']and fw in ('ow24','ow25')
   if r['state']not in('review','passed'):
    assert os.getenv('INTERIM'),name
    continue
   assert r['ref']
   d=o/'runs'/r['ref'];e=d/'evidence';m=read(d/'manifest.json')
   assert m['test']=='steady_state'and m['server']=='sing-box' and m['fw']==fw and m['id']==r['ref']and m['stopped']and m['kvm']['enabled']
   a=e/'steady/complete.json';code=read(a) if a.is_file()else {}
   if code:
    assert code['duration_seconds']==1200 and code['original_configuration_restored']
   ok=r['state']=='passed'
   assert not ok or m['ok']and not r['rc']and code['ok']and m['powered_off']and m['status']==0
   assert (group=='shortPackets')==bool(m.get('pcap_mode'))
   err=None;elapsed=None;phase=None;hb_stale=None;allowed=None;held=None;wait=None;wire=None
   if not ok:
    err='guest assertion'if not m.get('ok')else'guest shutdown or capture'
    for z in log(e,'test').splitlines()if (e/'test.log').is_file()else []:
     if not z.startswith('AssertionError: {')or "'elapsed'"not in z:continue
     try:
      item=ast.literal_eval(z.split(': ',1)[1])
     except (ValueError,SyntaxError):continue
     state=item.get('status',{})
     elapsed=round(item['elapsed'],3)
     phase=state.get('phase');allowed=state.get('enforcement')
     hb_stale=(state.get('heartbeat')or{}).get('stale')
     watch=state.get('fast_watch')or{}
     held=watch.get('holding');wait=watch.get('wait_remaining')
     wire=','.join(k for k,v in item.get('wire',{}).items()if not v)
     err='traffic or policy assertion'
   row=dict(job=name,firmware=fw,run=m['id'],success=ok,original_run=series==group,duration_requested_s=1200,first_error=err,elapsed_s=elapsed,policy=allowed,phase=phase,stale_heartbeat=hb_stale,service_hold=held,waiting_s=wait,missing_replies=wire,restored=code.get('original_configuration_restored'),started=r['start'],ended=r['end'],verified_later='',manifest_sha256=sha(d/'manifest.json'),result_sha256=sha(a)if a.exists()else '')
   history.append(row);byfw[fw].append((row,dict(r,job=name)))
 out=[];unresolved=[]
 for fw,entries in sorted(byfw.items()):
  entries.sort(key=lambda v:v[0]['started'])
  assert entries[0][0]['original_run']
  for i,(r,v)in enumerate(entries):
   if i:assert entries[i-1][0]['ended']<=r['started']
   if not r['success']:
    r['verified_later']=next((j['job'] for j,_ in entries if j['started']>r['ended']and j['success']),'')
    if not r['verified_later']:unresolved.append(r['job'])
  if entries[-1][0]['success']:out.append(entries[-1][1])
 tag='captured' if group=='shortPackets'else 'unmonitored'
 if history:table('steady-'+tag+'-attempts',history)
 print(group,len(history),'attempts',len(out),'verified',unresolved)
 if not os.getenv('INTERIM'):
  assert not unresolved and len(out)==2
 return out
if os.getenv('INTERIM'):
 for g in ['shortPackets','longPair']:verified_trials(g)
 sys.exit()
template=(w/'bin/steadySummary24.py').read_text()
assert template.count("else read(o/'campaigns'/group/'progress.json')")==1
template=template.replace("else read(o/'campaigns'/group/'progress.json')","else verified_trials(group)").replace("name=v['job']if group=='extended'else group+'/'+str(v['index']).zfill(3)","name=v['job']")
for kind in ('shortPackets','longPair'):
 sys.argv=['bin/steadySummary24.py',kind]
 exec(compile(template,sys.argv[0],'exec'),dict(verified_trials=verified_trials))
