"""Run selected pure upstream tests on a disposable copy. Do not run fixture-dependent suites here."""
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

import os,pathlib,tempfile,shutil,subprocess as sp,hashlib,json
A=pathlib.Path(__file__).resolve().parent
source=pathlib.Path((_lab_root + '/tmp/1.0.2-lab/src'))
suite={'lua5.1':('lua','core feature014 heartbeat_api native016 resource_metrics passwall_reconcile status_permit_reason'),
       'ucode':('uc','passwall_verdict passwall2_verdict passwall_proof passwall_redirect heartbeat_fast fast_state'),
       'node':('js','setup_ui ui')}
results=[]
with tempfile.TemporaryDirectory(dir=A/'tmp') as tmp:
 t=pathlib.Path(tmp)/'src'
 shutil.copytree(source,t)
 shutil.copyfile(t/'package/root/usr/lib/proxy-guard/fast-state.uc',t/'tests/fast-state.uc')
 env=dict(os.environ,PG_SOURCE=str(t),TMPDIR=tmp,HOME=tmp,TEMP=tmp,TMP=tmp)
 for command,(ext,tests) in suite.items():
  for name in tests.split():
   path='tests/'+name+'_test.'+ext
   assert (t/path).read_bytes()==(source/path).read_bytes()
   r=sp.run([command,path],cwd=t,env=env,timeout=30,capture_output=True,text=True)
   results.append(dict(path=path,sha256=hashlib.sha256((source/path).read_bytes()).hexdigest(),rc=r.returncode,stdout=r.stdout.replace(tmp,'WORK'),stderr=r.stderr.replace(tmp,'WORK')))
   print(path,r.returncode,r.stdout.strip()[-79:],r.stderr[:125])
(A/'baseline-offline.json').write_text(json.dumps(results,ensure_ascii=False,indent=1)+'\n')
