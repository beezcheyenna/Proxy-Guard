if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v10'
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
rows=[];pollrows=[]
test=sha(w/'opt/proto/session_v6.py')
if (w/'opt/proto/session_v6.py').read_bytes()==(w/'src/tests/native_standard_install.py').read_bytes():
 print('test snapshot verified')
else:
 assert os.environ.get('INTERIM')=='1'
pkgs={r['format'].lower():r['sha256']for r in csvs('builds')if r['architecture']=='x86_64'}
for job,e,m in campaign('installFinal'):
 fw=job['firmware']
 assert m['tester_sha256']==test
 assert m['poll_sha256']==sha(w/'opt/proto'/('poll-'+fw[-2:]))
 assert m['poll_rc']==m['test_rc']==0 and m['ok'] and m['powered_off'] and m['stopped']
 assert 'PASS poll disabled descriptors, 4096 iterations' in (e/'poll.log').read_text()
 pollrows.append(dict(firmware=fw,run=job['run'],as_expected=4096,test_binary_sha256=m['poll_sha256'],evidence_sha256=sha(e/'poll.log')))
 r=read(e/'install.json')
 c=r['checks'];fmt='ipk' if fw.endswith('24')else 'apk'
 assert r['ok'] and r['package_format']==fmt and pkgs[fmt]==r['package_sha256']
 assert sum(x.startswith('pre-install HTTP session')for x in c)==2
 assert sum(x.startswith('fresh installation leaves boot protection off') for x in c)==2
 assert all(any(x.startswith(k)for x in c)for k in ('the fixture closes','invalid boot flag','uninstall removes service','fresh reinstall','original HTTP session remains','all installed Standard','no unrelated','LuCI preserves'))
 stamp=float(re.search(r'HTTP login readiness seconds ([0-9.]+)',(e/'test.log').read_text())[1])
 rows.append(dict(firmware=fw,package_edition=fmt,checks=len(c),login_ready_s=stamp,same_session=True,invalid_rejected=True,default_off=True,unregistered=True,configuration_preserved=True,session_closed=True,run=job['run'],test_sha256=test,install_log_sha256=sha(e/'install.json')))
assert len(rows)==len({r['firmware']for r in rows})==6
table('live-installation',rows)
controls=[]
for job,e,m in campaign('uciDrafts'):
 log=(e/'test.log').read_text()
 assert '"revert"' in (e/'schema.log').read_text()
 assert re.findall(r'STATUS revert (.+)',log)==['error [] -32002']*3
 assert re.findall(r'OBSERVED changes (.+)',log)==['False','True','True','True','True']
 controls.append(dict(firmware=job['firmware'],run=job['run'],empty=-32002,staged=-32002,rejected=-32002,identical=True,log_sha256=sha(e/'test.log')))
assert len(controls)==2
save('draft-controls',controls)
diagnosis={}
for series in ('liveInstall','liveVendors'):
 for r,e,m in campaign(series,False):
  if r['passed']=='True':continue
  t=(e/'test.log').read_text();fw=r['firmware']
  if fw=='is24':
   assert 'exit status 7' in t and 'sid=existing_session()' in t and 'PASS native package' not in t
   reason='Initial HTTP listener not ready before installation'
  else:
   assert "AssertionError: ('uci', 'revert', [])" in t and "PASS invalid boot flag" in t
   reason='Test requested a UCI operation rejected by HTTP RPC after the configuration check'
  diagnosis[r['job']]=dict(type='test fixture',finding=reason,comparisons=next(x['job']for x in csvs('cases')if x['firmware']==fw and x['job'].startswith('installFinal/')))
assert len(diagnosis)==7
save('installation-reviews',diagnosis)
a=o/'analysis'
assert not (a/'cppcheck.log').read_bytes() and not (a/'shellcheck.log').read_bytes()
assert len((a/'shell-input').read_text().splitlines())==9
warnings=[l.split('warning: ')[1]for l in (a/'clang.log').read_text().splitlines()if 'warning: ' in l]
assert len(warnings)==1 and 'recv' in warnings[0] and '-1' in warnings[0] and 'Assuming field \'revents\' is not equal to 0' in (a/'clang.log').read_text()
files=list((w/'build/src-v10/package/src').glob('*.c'))
assert len(files)==10 and all(sha(f)==sha(w/'src/package/src'/f.name)for f in files)
save('static-analysis',dict(tools=(a/'tools').read_text().splitlines(),input_C=len(files),cppcheck_warnings_performance_portability=0,shell_scripts=9,shellcheck_error_severity=0,clang_warnings=warnings,analysis='The indicated path assumes poll reports an event for fd -1. The event field was zero on timeout and with a neighbouring ready descriptor on all six firmware builds. The call to recv is guarded by that field.',warning_log_sha256=sha(a/'clang.log'),probe_source_sha256=sha(w/'opt/proto/verify_poll.c'),probes=pollrows,iterations=sum(r['as_expected']for r in pollrows)))
print('live install',len(rows),sum(r['checks']for r in rows),'poll',sum(r['as_expected']for r in pollrows))
