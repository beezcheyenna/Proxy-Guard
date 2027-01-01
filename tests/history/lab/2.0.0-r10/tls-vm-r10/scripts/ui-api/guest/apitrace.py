"""Observe only the synthetic test guest's effective state alongside existing loopback flow evidence."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,time,subprocess
from wire import O,D,clock,write
assert O.is_mount() and D.exists()
started=clock()
while not (D/'stop').exists() and clock()-started < 220:
 before=clock()
 try:
  reply=json.loads(subprocess.check_output(['ubus','-t','3','call','proxy_guard','status'],timeout=4))
  write('api-effective',start=before,**{n:reply[n] for n in ('enforcement','mode','phase','enabled','stale','last_probe_ok','firewall_present') if n in reply})
 except Exception as e:
  write('api-effective',start=before,failed=type(e).__name__)
 time.sleep(1.1)
