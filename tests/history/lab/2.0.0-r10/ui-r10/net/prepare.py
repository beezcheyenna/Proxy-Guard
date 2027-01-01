"""Private r10 test suite. Fresh copy of the r9 harness. No prior results imported."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import ast,os,sys,shutil,pathlib,hashlib,difflib
from pathlib import Path as P
old=P((_lab_root + '/projects/2.0.0-r9'));q=P((_lab_root + '/projects/2.0.0-r10'))
assert P.cwd()==q and not (q/'scripts/net').exists()
os.umask(0o077)
shutil.copytree(old/'scripts/net','scripts/net')
for name in ['proceed.py','pin.py','review.py','timing.py','collect.py','coverage.py','closed.py','reloads.py','report.py','final.sh','run.sh']:
 shutil.copy2(old/'net'/name,q/'net'/name)
before=(old/'net/commands').read_text().splitlines()
assert len(before)==7 and before[-1].startswith('G ')
P('net/commands').write_text('\n'.join(before[:-1]+['D2 is24 pwxr restart vless tcp ping observed','H is24 pwxr restart vless tcp ping observed monitoronly',before[-1]])+'\n')
for p in list(P('scripts/net').rglob('*'))+list(P('net').iterdir()):
 if not p.is_file() or p.name in ('prepare.py','commands'):continue
 s=p.read_text().replace(old.name,q.name).replace('r9','r10').replace('2.0.0-9','2.0.0-10').replace("('2.0.0',9,False)","('2.0.0',10,False)").replace('VER[1]','VER[1:]').replace('M.PACKAGE_RELEASE = 9','M.PACKAGE_RELEASE = 10').replace("['release']==9","['release']==10")
 if p.name=='runner.py':
  s=s.replace('af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba','__PENDING_PIN__')
  assert s.count('VER[1:]')==3
 if p.name=='init.sh':
  s=s.replace('in 9)','in 10)')
  assert 'in 10)' in s
 if p.name=='suite.py':
  s=s.replace("gate('reloaded-stable','off' if 'guardoff' in options else 'allowing',expected,60)","gate('reloaded-stable','off' if any(x in options for x in ('guardoff','monitoronly')) else 'allowing',expected,60)")
  s=s.replace("   checktransition('reload')","""   elif 'monitoronly' in options:
    apply({'enabled':1,'mode':'monitor','boot_guard':0})
    monitor=gate('monitor-control','off',expected,48)
    report('monitor.enabled',monitor.get('enabled'),True)
    report('monitor.mode',monitor.get('mode'),'monitor')
   checktransition('reload')""")
  assert s.count('monitoronly')==2
 if p.name=='coverage.py':
  s=s.replace("'net-D2':22}","'net-D2':22,'net-H':27}").replace("'net-D2','net-E'","'net-D2','net-H','net-E'")
 if p.name=='reloads.py':s=s.replace("'net-D2','net-E'","'net-D2','net-E','net-H'")
 if p.name=='report.py':continue  # final report writer customized after staging
 if p.suffix=='.py':ast.parse(s)
 p.write_text(s)
P('net/guest.diff').write_text(''.join(line for name in ['init.sh','suite.py']for line in difflib.unified_diff((old/'scripts/net/guest'/name).read_text().splitlines(True), (q/'scripts/net/guest'/name).read_text().splitlines(True),fromfile='r9/'+name,tofile='r10/'+name)))
