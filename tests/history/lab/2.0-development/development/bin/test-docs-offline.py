# Run the documentation unit fixtures, replacing only their calls to Git.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import subprocess,sys,unittest,os,pathlib,importlib.util,hashlib
from unittest import mock
P=pathlib.Path
root=P(os.environ['W']).resolve()
file=root/'src/tools/tests/test_check_docs.py'
spec=importlib.util.spec_from_file_location('doc_validation_tests',file)
tests=importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests)
indexes={};refs={};counts={}
def memory_repo(cmd,*args,**kwargs):
 assert cmd[:2]==['git','-C'],cmd[:2]
 d=P(cmd[2]).resolve()
 assert (root/'tmp') in d.parents,d
 args=cmd[3:]
 while args[0]=='-c':args=args[2:]
 action=args[0];counts[action]=counts.get(action,0)+1
 if action=='init':indexes[d]={}
 elif action=='add':
  for rel in args[1:]:indexes[d][rel]=(d/rel).read_text()
 elif action=='commit':
  refs[d,'HEAD']=dict(indexes[d])
 elif action=='tag':
  refs[d,'refs/tags/'+args[1]]=dict(refs[d,'HEAD'])
 elif action=='cat-file' and args[1]=='blob':
  ref,name=args[2].split(':',1);data=refs.get((d,ref),{}).get(name)
  return subprocess.CompletedProcess(cmd,0 if data is not None else 128,stdout=data or '',stderr='')
 else:raise RuntimeError(action)
 return subprocess.CompletedProcess(cmd,0,stdout='',stderr='')
with mock.patch('subprocess.run',side_effect=memory_repo):
 suite=unittest.defaultTestLoader.loadTestsFromModule(tests)
 result=unittest.TextTestRunner(verbosity=2).run(suite)
 print('IN-MEMORY Git fixture only, no external Git process:',counts)
 assert result.testsRun>=20 and result.wasSuccessful() and not result.skipped
 assert counts['cat-file']>=4
