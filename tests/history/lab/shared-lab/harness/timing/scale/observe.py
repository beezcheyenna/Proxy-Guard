if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,os,sys,json
assert os.geteuid()==0 and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
run=P('/var/run/proxy-guard')
def txt(p):
 try:return p.read_text(errors='replace')
 except OSError:return ''
def get(f):
 try:return json.loads(txt(run/f))
 except ValueError:return {}
old={};done=False
start=time.monotonic();n=0
with open('/tmp/pg-scale.jsonl','x',buffering=1)as fp:
 while time.monotonic()-start<700:
  rule=txt(run/'pw-set-change');scope=txt(run/'pw-scope-change')
  s=get('status.json');fast=get('fast.json')
  row=dict(pw='运行完成'in txt(P('/tmp/log/passwall.log')),backend='one.test:443' in txt(P('/tmp/pg-early-boot/backend.log')),
    sets=rule[:90],scope=scope[:90],phase=s.get('phase'),fast=fast.get('phase'),pending=s.get('passwall_path_pending'),
    probe=s.get('last_probe_id'),ok=s.get('last_probe_ok'),running=s.get('probe_running'),waiting=s.get('probe_waiting'),reason=s.get('reason'))
  if row!=old:
   print(json.dumps(dict(t=round(time.monotonic(),3),epoch=time.time(),**row),ensure_ascii=False),file=fp)
   old=row
  if row['backend']and row['pw']and row['ok']and row['phase']=='healthy':
   n+=1
   if n>=18:
    P('/tmp/pg-scale.done').touch()
    break
  else:n=0
  time.sleep(.2)
