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


previous=P(os.environ['PRIOR'])/'opt/release17'
outcomes=[];aborted=[]
fw_names='ow24 ow25 im24 im25 is24 is25'.split()
modes='natural hold unreadable rollback committed'.split()
early=bool(os.getenv('INTERIM'))
for build,base in [('earlier',previous),('current',w)]:
 b=base/'artifacts/v14'
 for kind in (['pending-reinstall'] if base==previous else ['pending-reinstall','pending-remove']):
  for mf in sorted((b/kind).glob('*/manifest.json')):
   d=mf.parent;m=read(mf)
   if early and not m.get('stopped'):continue
   assert m['id']==d.name and m['stopped'] and m['powered_off'] and m['status']==0
   assert m['kvm']['enabled'] and m['command'][m['command'].index('-nic')+1]=='none'
   fw=m['fw'];mode=m['held']
   assert fw in fw_names and mode in modes
   image=base/'vm/base'/('driver-'+fw[-2:]+'-v14.raw')
   assert sha(image)==m['current_media'] and any(str(image)in a for a in m['command'])
   stem=base/'vm/v14/prepared'/(fw+'-guard.qcow2')
   assert str(stem)==m['base'] and sha(stem)==read(stem.with_suffix('.json'))['sha256']
   package,=(b/'gnu17-set').glob('*x86_64.'+('ipk'if fw.endswith('24')else'apk'))
   assert sha(package)==sha(base/'build'/('media-'+fw[-2:]+'-v14')/package.name)
   logtext=log(d,'result')
   entries=[json.loads(t[7:])for t in logtext.splitlines() if t.startswith('RECORD ')]
   summary=dict(build=build,operation=kind,firmware=fw,mode=mode,run=d.name,package=sha(package),control=sha(mf),test=m['tester_sha256'],log=sha(d/'result.log'),timestamp=m['end'])
   if not entries:
    assert m['test_rc']==1 and not m['ok']and kind=='pending-reinstall'
    if base==previous:
     assert m['index']=='1'and mode=='natural' and 'JSONDecodeError'in logtext
     reason='Empty success reply from the test UCI setter was parsed as JSON'
    else:
     assert m['index']=='2'and fw=='ow24' and mode in ('natural','hold') and 'assert export.is_mount()'in logtext
     reason='Test guest did not mount its evidence directory'
    aborted.append(dict(**summary,reason=reason));continue
   assert len(entries)==1 and not m['test_rc']
   r,=entries
   assert r==m['record'] and not r['rc']and r['package']==sha(package)
   if base==previous:
    assert m['index']=='2'and r['held']==mode and r['confirmed_saved'] and not r['pending']
    assert m['tester_sha256']==sha(base/'opt/proto/trialInstallB15.py')
    expected=mode=='committed'or fw.endswith('25')
    assert m['ok']==r['matches']==expected
    assert r['candidate_retained']==fw.endswith('24')
   else:
    assert m['ok'] and r['matches'] and r['candidate_retained']==(mode=='committed')
    assert r['baseline_restored']==(mode!='committed')
    if kind=='pending-reinstall':
     assert m['controller_sha256']==sha(w/'bin/trialInstall16.py')and m['tester_sha256']==sha(w/'src/tests/native_package_replacement.py')
     assert r['phase']==mode and 'PASS force-reinstall respects' in logtext and (d/'installer.log').stat().st_size>8
    else:
     assert m['controller_sha256']==sha(w/'bin/trialRemove16.py') and m['tester_sha256']==sha(w/'opt/proto/trialRemove16.py')
     assert r['removed'] and r['prior_files']['proxy_guard'] and not r['reinstall_rc'] and r['confirmed_saved'] and not r['pending']
   outcomes.append(dict(**summary,matched=r['matches'],restored=r['baseline_restored'],retained=r['candidate_retained'],installer_rc=r['rc']))
print('Verified trials',collections.Counter((r['build'],r['operation'],r['matched'])for r in outcomes),'harness',len(aborted))
if early:sys.exit()
assert len(aborted)==2 and all(row['build']=='earlier'for row in aborted)
for t in aborted:
 later,=[r for r in outcomes if all(r[k]==t[k] for k in ['build','operation','firmware','mode']) and r['timestamp']>t['timestamp']]
 t['corrected']=later['run']
for b,k,c in [('earlier','pending-reinstall',8),('current','pending-reinstall',30),('current','pending-remove',30)]:
 rows=[r for r in outcomes if r['build']==b and r['operation']==k]
 assert len(rows)==c and len({(r['firmware'],r['mode'])for r in rows})==c
table('confirmation-tests',outcomes)
table('confirmation-incomplete-fixtures',aborted)
save('confirmation-summary',dict(before=sum(r['build']=='earlier'for r in outcomes),prior_incorrect_confirmations=sum(not r['matched']for r in outcomes),current=sum(r['build']=='current'for r in outcomes),current_incorrect_confirmations=0,incomplete_test_launches=len(aborted),firmware=fw_names,modes=modes))
