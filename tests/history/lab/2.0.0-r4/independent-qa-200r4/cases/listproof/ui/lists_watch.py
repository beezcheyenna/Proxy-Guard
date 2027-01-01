"""Read-only UCI observer inside the isolated router guest."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import time,subprocess as sp,json,hashlib,re
from pathlib import Path as P
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and P('/mnt/out').is_mount()
out=P('/mnt/out');stop=P('/tmp/qa-lists-stop')
start=time.monotonic()
last=None
while not stop.exists() and time.monotonic()-start<495:
 try:
  raw=P('/etc/config/proxy_guard').read_bytes()
  sha=hashlib.sha256(raw).hexdigest()
  if sha!=last:
   last=sha
   fields={}
   for kind,k,v in re.findall(r"^\s*(option|list)\s+(enabled|proxy_ports|dns_ports|socks_port|setup_complete)\s+'?([^'\s]+)",raw.decode(),re.M):
    if kind=='list':fields.setdefault(k,[]).append(v)
    else:fields[k]=v
   with (out/'lists-uci.jsonl').open('a')as f:print(json.dumps(dict(t=time.monotonic(),wall=time.time(),sha=sha,fields=fields)),file=f)
   (out/'lists.ready').touch()
 except FileNotFoundError:pass
 time.sleep(.25)

