if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import time,json,os
root=P('/var/run/proxy-guard')
assert os.geteuid()==0 and P('/etc/pgvm-fixture').is_file() and P('/mnt/pg-evidence').is_mount() and P('/usr/share/pg-lab-boot/early.py').exists()
def load(name):
 try:return json.loads((root/name).read_text())
 except (ValueError,OSError):return {}
def project(v,ks):return {k:v.get(k) for k in ks.split() if k in v}
stop=time.monotonic()+340
with open('/mnt/pg-evidence/watch.jsonl','x',buffering=1) as file:
 old=None
 while time.monotonic()<stop:
  s=load('status.json');w=load('fast.json')
  st=project(s,'last_probe_id last_probe_at last_probe_ok last_attempt_uptime last_attempt_at probe_started probe_waiting probe_running reason phase passwall_path_pending passwall_path_error successes failures')
  st['probes']=[project(p,'host curl_code http_code milliseconds ok') for p in s.get('probes') or []]
  st['fast']=project(w,'phase holding delay_until boot_pending notice log_pending trip')
  st['watch']=project(w.get('log_watch')or {},'available pending readiness')
  if old!=st:
   print(json.dumps(dict(t=round(time.time(),3),up=round(time.monotonic(),3),s=st),ensure_ascii=False),file=file)
   old=st
  if w.get('phase')=='normal' and s.get('last_probe_ok') and (s.get('last_probe_id') or 0)>5:break
  time.sleep(.16)
