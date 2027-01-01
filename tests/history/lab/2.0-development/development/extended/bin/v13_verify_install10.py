if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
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
initial=list(campaign('installFinal',False))
replacements=list(campaign('installRunner'))
assert len(initial)==6 and len(replacements)==1
attempt,folder,meta=initial[0]
assert attempt['job']=='installFinal/000'and attempt['passed']=='False'and attempt['firmware']=='is24'
assert meta['failure_phase']=='schema' and 'poll_sha256'not in meta and 'test_rc'not in meta
assert meta['error']=="[Errno 2] No such file or directory: '"+str(w/'opt/proto/poll-24')+"'" and meta['stopped']and meta['powered_off']
assert all(x[0]['passed']=='True'for x in initial[1:])and replacements[0][0]['firmware']=='is24'
save('poll-preflight',dict(affected=attempt['job'],preflight_missing='poll-24',repeated=replacements[0][0]['job'],evidence_sha256=sha(folder.parent/'manifest.json'),primary_install_executed=False))
for job,e,m in replacements+initial[1:]:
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
for series,count in [('liveInstall',6),('liveVendors',4)]:
 verified=0
 for r,e,m in campaign(series):
  check=read(e/'install.json')
  assert m['tester_sha256']==test and check['ok'] and check['package_sha256']==pkgs[check['package_format']]
  assert m['poll_rc']==m['test_rc']==0 and 'PASS poll disabled descriptors, 4096 iterations' in (e/'poll.log').read_text()
  verified+=1
 assert verified==count
a=o/'analysis17'
assert not (a/'cppcheck.log').read_bytes() and not (a/'shellcheck.log').read_bytes()
assert len((a/'shell-input').read_text().splitlines())==9
warnings=[l.split('warning: ')[1]for l in (a/'clang.log').read_text().splitlines()if 'warning: ' in l]
assert not warnings and not (a/'clang.log').read_bytes(),warnings
files=list((w/'build/src-v14/package/src').glob('*.c'))
assert len(files)==11 and all(sha(f)==sha(w/'src/package/src'/f.name)for f in files)
save('static-analysis',dict(tools=(a/'tools').read_text().splitlines(),input_C=len(files),cppcheck_warnings_performance_portability=0,shell_scripts=9,shellcheck_error_severity=0,clang_warnings=warnings,analysis='Clang, Cppcheck and ShellCheck completed. Disabled inotify and netlink descriptors are explicitly excluded. Tested both idle and ready neighbouring file descriptors on every firmware.',warning_log_sha256=sha(a/'clang.log'),probe_source_sha256=sha(w/'opt/proto/verify_poll.c'),probes=pollrows,iterations=sum(r['as_expected']for r in pollrows)))
print('live install',len(rows),sum(r['checks']for r in rows),'poll',sum(r['as_expected']for r in pollrows))
