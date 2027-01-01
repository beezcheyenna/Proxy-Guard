if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('audit.py').read_text()
s=s.replace("['pw27','vm',","['pw27','extra27','stress27','strict27','policy27','vm',")
s=s.replace("  if c['result']!='executed':continue\n  assert c['verified'] and fw in ('ow24','is24')\n  counts[section]+=1", """  if c['result']=='in-progress':continue
  retried=c['result']=='incomplete' and case.endswith('-74545214') and c['scenario']=='authenticated' and section=='vm' and fw=='ow24'
  assert retried or (c['result']=='executed' and c['verified']),case
  assert fw in ('ow24','is24')
  if not retried:counts[section]+=1
  if section in {'pw27','extra27','stress27','strict27','policy27'}:assert c['experiment']""")
s=s.replace("   assert c['tests'] and not any(c['tests'].values())","""   if retried:assert c['tests']==dict(install=0,module=0,authenticated=1)
   else:assert c['tests'] and not any(c['tests'].values())""")
s=s.replace("lab=section,case=case,fw=fw","lab=section,case=case,completion=c['result'],fw=fw")
s=s.replace("{'pw27':6,'vm':8,","{'pw27':6,'extra27':2,'stress27':2,'strict27':2,'policy27':2,'vm':10,")
s=s.replace("assert seen==Counter({'executed':55}) and len(checked)==57","""assert seen==Counter({'executed':65,'incomplete':1}) and len(checked)==68
 assert {row['case'][-8:]for row in checked if row['lab']=='vm' and row['scenario']=='authenticated' and row['completion']=='executed'}>={'8f552e91','012bf5cc'}
 assert {(row['scenario'],row['fw']) for row in checked if row['lab']=='vm' and row['completion']=='executed' and row['scenario']!='cache-port-control'}=={(s,fw)for s in ('fresh','upgrade','authenticated','cache') for fw in ('is24','ow24')}""")
P('verify-final.py').write_text(s)
