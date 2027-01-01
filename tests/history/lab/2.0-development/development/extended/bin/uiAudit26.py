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
interim=os.getenv('INTERIM')
if os.getenv('BASELINE_UI')=='core17':
 assert interim
 o=w.parent/'core17/artifacts/v14'
 dest=w/'artifacts/v14/analysis17'
sizes={'nativetx':3,'ports':10,'drafts':13,'draftmore':5,'nativelang':16,'fields':16,'delay':6}
allfw=['ow24','ow25','im24','im25','is24','is25']
records=[];runs={};data={};failed={};testcases=[];corrupt=[];missing=[];current=[];signatures={}
expected=set(itertools.product(allfw,sizes))
for group in ('ui','ui-cross'):
 for mf in sorted((o/group).glob('browser-*/manifest.json')):
  m=read(mf);d=mf.parent
  if 'router'not in m:current.append(m['id']);continue
  path=o/group/m['router'];g=read(path/'manifest.json')
  if not m.get('stopped')or not g.get('stopped'):current.append(m['id']);continue
  assert m['id']==g['browser']==d.name and g['id']==m['router']==path.name
  suffix=m['scenario'];fw=g['fw']
  assert g['scenario']==suffix and suffix in sizes and (fw,suffix)in expected
  assert group==('ui' if fw.startswith('ow')else'ui-cross')
  verified_driver=auditDriver(m,g)
  if (fw,suffix)in signatures:assert signatures[(fw,suffix)]==(verified_driver,m['revision'])
  signatures[(fw,suffix)]=(verified_driver,m['revision'])
  f=d/'evidence/ui.json';j=read(f)if f.exists()and f.stat().st_size else {}
  valid=all(z.get('ok')and z.get('powered_off')and z.get('status')==0 and not z.get('error')and z.get('overlay_checked')and z.get('kvm',{}).get('enabled')for z in (m,g))and m.get('result')=='done-0'
  result=bool(valid and j.get('ok'))
  culprit=[z.get('name','unknown')for z in j.get('cases',[]) if not z.get('ok') or z.get('failure')]
  errors=[(case['name'],s,warning) for case in j.get('cases',[]) for s,session in case['sessions'].items() for warning in session['app']]
  unclean=bool(errors)
  if unclean:
   result=False
   culprit.extend(x[0] for x in errors if x[0] not in culprit)
  item=dict(app_errors=len(errors),request_aborted_by_browser=sum('XHR request aborted by browser'in str(err)for _,_,err in errors),firmware=fw,group=suffix,run=m['id'],router=m['router'],start=m['created'],end=m['end'],browser=j.get('browser',''),revision=m['revision'],ok=result,boot_and_shutdown=bool(valid),scenarios=len(j.get('cases',[])),failed_cases=' '.join(culprit),manifest_sha256=sha(mf),router_sha256=sha(path/'manifest.json'),evidence_sha256=sha(f)if f.exists()else'',driver_sha256=m['driver_hash'],driver_files_sha256=verified_driver,repeated_by='')
  records.append(item);key=(fw,suffix)
  if not result:
   failed[m['id']]=item
   if m['ok'] and g['ok']and j.get('ok')and not valid:corrupt.append(m['id'])
   continue
  assert not culprit and len(j['cases'])==sizes[suffix] and j['scenario']==suffix
  assert len(set(z['name']for z in j['cases']))==sizes[suffix]
  if g.get('settled_network'):
   assert 'NETWORK-READY' in (path/'before-network.log').read_text()
   if suffix!='nativelang':assert 'OVERLAY-READY'in(path/'test-options.log').read_text()and g.get('offload_in_overlay') is False
  cases=[]
  for c in j['cases']:
   assert c['ok']and not c.get('failure')and all(not session['app']for session in c['sessions'].values()),(fw,c['name'])
   v=c.get('observed',{})
   if suffix=='delay':
    assert v['recovered'] and not v['repaint'] and v['wrongFor']==0 and v['from']!=v['to']
    assert (v['holdMs']>=6000 and v['warning']) if 'direct' not in c['name']else(v['holdMs']==0 and not v['warning'])
   if suffix=='ports':
    tagname=c['name'].removeprefix('r12-')
    autodetect=tagname in ['first-detected','switch-follow','existing-log']
    port='1081' if tagname=='switch-follow' else '1080' if autodetect else '12345'
    assert str(v['shown'])==str(v['saved'])==port and str(v['auto'])==str(int(autodetect)),(fw,tagname)
    if tagname!='unwatched':
     assert v['client']==('passwall2'if tagname.startswith('switch-')else'nikki') and str(v['effective'])==port,(fw,tagname)
   if suffix=='fields' and c['name'].startswith('r17-'):
    assert v==[['off',False,True],['all',True,False],['specific',False,False]]
   if suffix in ('drafts','draftmore')and isinstance(v,dict):
    if 'before'in v and 'after'in v:assert v['before']==v['after'],(fw,c['name'])
    if 'trialDebug'in v and v.get('action')in ('apply','stage','direct'):assert v['trialDebug']=='1'and v['trialMethod']=='web'
   if group=='ui-cross':
    for item2 in c.get('dismissals',[]):
     if suffix=='draftmore' and c['name'].startswith('r15-cross-') and fw.startswith('is') and 'openWizard' in item2:
      assert item2['openWizard']and item2['fieldAccessible']and not item2['painted']and not item2['intercepts']
     else:assert not any(item2[p]for p in ('modal','painted','intercepts','overlay'))
    if suffix=='draftmore' and c['name'].startswith('r15-cross-'):
     assert v['before']==v['after']=='12345'and v['stayedInWizard']
     if v['action']in ('confirm','cancel'):
      assert c['foreign']['cancel']and c['foreign']['confirm']and v['otherChange']==('74'if v['action']=='confirm'else'64')
      if fw.startswith('is'):assert len(c['dismissals'])==2 and sum(bool(i.get('fieldAccessible'))for i in c['dismissals'])==1 and sum(bool(i.get('underlyingAction'))for i in c['dismissals'])==1
    if fw.startswith('is') and suffix=='drafts'and c.get('foreign'):
     assert c['dismissals']and c['foreign']['confirmDisabled']and c['foreign']['cancelDisabled'] and c['foreign']['owned'] is False
   cases.append(dict(firmware=fw,group=suffix,scenario=c['name'],passed=True,browser_run=d.name))
  runs.setdefault(key,[]).append(item)
  data[m['id']]=cases
for k in sorted(expected):
 if k not in runs:missing.append(k);continue
 accepted=sorted(runs[k],key=lambda r:r['start'])[-1]
 testcases.extend(data[accepted['run']])
for row in failed.values():
 matches=[s for s in runs.get((row['firmware'],row['group']),[])if s['start']>row['end']]
 if matches:row['repeated_by']=matches[0]['run']
 else:print('unresolved',row['run'],row['firmware'],row['failed_cases'])
if records:table('browser-history',records)
if testcases:table('browser-cases',testcases)
print('groups',len(runs),'cases',len(testcases),'attempts',len(records),'review',len(failed),'progressing',len(current),'corrupt',corrupt)
if not interim:
 assert not corrupt and not current and all(z['repeated_by']for z in failed.values())
 assert not missing and len(testcases)==414 and len(runs)==42
 save('browser-summary',dict(distinct_cases=len(testcases),groups=len(runs),attempts=len(records),initial_or_repeat_failures=len(failed),matched=True,by_group=sizes,firmware=allfw))
