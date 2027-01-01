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

from pathlib import Path as P
import json,hashlib,subprocess,sys,os,fcntl,datetime,re
os.umask(0o077)
q=P((_lab_root + '/projects/2.0.0-r10'))
assert q==P.cwd()
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
plan=json.loads(P('flows/plan.json').read_text())
cases={r['id']:r for r in plan['cases']}
commands=sys.argv[1:]or list(cases)
stamp=lambda:datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
with P('logs/flows-exclusive.lock').open('a')as lock:
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 for command in commands:
  assert re.fullmatch('[a-z0-9-]+',command)
  row=cases[command.split('-')[0]];kit=P(row['script']);group='flows-'+command
  assert sha(P('candidate/SHA256SUMS'))==plan['sha']==json.loads(P('checks/r10.json').read_text())['sha']
  for f,v in row['pinned'].items():assert sha(kit/f)==v,f
  args=[sys.executable,'-Bu',str(kit/'runner.py'),*row['args']]
  with P('logs/'+group+'.log').open('x') as log:
   print(stamp(),group,'start',flush=True)
   with P('flows/commands.tsv').open('a') as o:print(stamp(),command,' '.join(args),sep='\t',file=o)
   rc=subprocess.run(args,stdout=log,stderr=subprocess.STDOUT,env=dict(os.environ,GROUP7=group,CAP7='8')).returncode
   print(stamp(),group,rc,flush=True)
   with P('flows/end.tsv').open('a') as o:print(stamp(),command,rc,sep='\t',file=o)
