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


import tempfile,subprocess,stat
def fileset(folder):
 assert folder.is_dir() and not folder.is_symlink()
 rec=[]
 for f in sorted(folder.rglob('*')):
  assert not f.is_symlink()
  if f==folder/'lost+found':
   assert f.is_dir()and not list(f.iterdir())
   continue
  assert f.is_dir()or f.is_file()
  rec.append([f.relative_to(folder).as_posix(),stat.S_IMODE(f.stat().st_mode),sha(f)if f.is_file()else None])
 assert rec
 return rec
def auditDriver(m,g):
 image=m['driver'];revision=m['revision']
 assert image==g['driver']and re.fullmatch(r'[a-zA-Z0-9-]+[.]raw',image)
 assert revision==g['revision']and re.fullmatch(r'[a-zA-Z0-9-]+',revision)
 disk=o/'ui'/image
 assert not disk.is_symlink()and sha(disk)==g['driver_hash']==m['driver_hash']
 ref=fileset(o/'ui'/revision)
 with tempfile.TemporaryDirectory(prefix='ui-evidence-',dir=w/'tmp')as folder:
  cmd=subprocess.run(['/usr/sbin/debugfs','-R','rdump / '+folder,str(disk)],capture_output=True,timeout=12,check=True)
  loaded=fileset(P(folder))
  assert loaded==ref,(image,revision,[p for p in loaded if p not in ref][:2],[p for p in ref if p not in loaded][:2])
 return hashlib.sha256(json.dumps(loaded,separators=(',',':')).encode()).hexdigest()

records=[]
for f in sorted(o.glob('draft-clock24/browser-*/manifest.json')):
 m=read(f)
 if not m.get('stopped'):
  assert os.getenv('INTERIM')
  continue
 g=read(f.parent.parent/m['router']/'manifest.json')
 assert all(x['powered_off']and x['status']==0 and x['overlay_checked'] for x in (m,g))
 assert m['revision']=='drafttime24'and g['fw']=='im24'
 ds=auditDriver(m,g)
 ui=f.parent/'evidence/ui.json';j=read(ui);rs=j['cases']
 assert len(rs)==6
 for r in rs:
  dump=f.parent.parent/m['router']/(r['name']+('-end.json' if r['ok']else'-error.json'))
  end=read(dump);reason=r.get('failure','')
  assert r['ok'] or reason.startswith('TimeoutError: page.screenshot: Timeout')
  assert not end['pending']and end['status']['enforcement']=='allowing'
  t=r['timing']
  def event(kind,n=0):
   return [p for p in t if p['kind']==kind][n]
  base=event('second-save-click')['ms']
  def after(kind):
   v=[p['ms'] for p in t if p['kind']==kind and p['ms']>base and 'set'in p.get('calls',[])]
   assert len(v)==1
   return v[0]-base
  sent=after('router-rpc-start');endms=after('router-rpc-complete')
  req=event('read-request')['ms']-base;early=event('first-read')['ms']-base;settled=event('settled')['ms']-base
  assert req<=early<=settled and sent<=endms<=settled
  assert event('first-state')['draft']=='0'and event('first-state')['active']=='allowing'
  assert event('settled')['draft']=='1'and event('settled')['active']=='allowing'
  immediate=event('first-read')['draft']
  assert immediate in ('0','1') and (immediate=='1')==r['firstReadRestored']
  outlier=immediate=='0'
  records.append(dict(run=m['id'],case=r['name'],fw=g['fw'],save_started_ms=round(sent,2),save_response_ms=round(endms,2),read_started_ms=round(req,2),read_response_ms=round(early,2),initial_draft=immediate,read_before_save_response=early<endms,settled_read_ms=round(settled,2),settled_draft=event('settled')['draft'],guard=end['status']['enforcement'],case_including_screenshot=r['ok'],screenshot_timeout=not r['ok'],driver_files_sha256=ds,runtime_snapshot_sha256=sha(dump),configuration_sha256=end['config_sha256'],manifest_sha256=sha(f),evidence_sha256=sha(ui)))
assert records and len({r['configuration_sha256'] for r in records})==1
table('draft-save-timing',records)
out=dict(samples=len(records),read_previous_draft=sum(r['initial_draft']=='0' for r in records),raced_reads=sum(r['initial_draft']=='0'and r['read_before_save_response']for r in records),confirmed_after_completion=sum(r['settled_draft']=='1'for r in records),screenshot_timeouts=sum(r['screenshot_timeout']for r in records),configuration_identical=True,scope='Supplemental diagnostics only. Original assertions and the original same-driver rerun are recorded separately. Response times are measured from immediately before clicking Save. A response observed after a read does not establish server-side ordering.')
save('draft-save-summary',out)
print(out)
