#!/usr/bin/env python3
"""Native schedule interval comparison in a fresh, offline OpenWrt VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
from pathlib import Path
import subprocess
import sys
import time

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
for family in ('-4','-6'):
    assert not subprocess.check_output(['ip',family,'route','show','default']).strip()
logs=Path('/mnt/pg-evidence')
assert logs.is_mount()
mode=sys.argv[1]
assert mode in ('steady','check','commit','replace','renew')
env={**os.environ,'TZ':'UTC0'}
table='pg_lab_schedule'
def nft(*args,script=None):
    return subprocess.run(['nft',*args],input=script,text=True,capture_output=True,env=env,check=True).stdout

lease_set='set active { type ifname; flags timeout; }' if mode=='renew' else ''
lease_match='oifname @active ' if mode=='renew' else ''
nft('-f','-',script=f"""table inet {table} {{
 set intervals {{ typeof meta time; flags interval; }}
 {lease_set}
 counter passed {{ }}
 counter dropped {{ }}
 chain slot {{
  {lease_match}meta time @intervals counter name passed return
  counter name dropped drop
 }}
 chain output {{
  type filter hook output priority -10; policy accept;
  oifname "lo" ip daddr 127.0.0.1 udp sport 32105 jump slot
 }}
}}
""")
def ranges():
    now=int(time.time())
    return f'flush set inet {table} intervals\nadd element inet {table} intervals {{ {now}-{now+90} }}\n'
def snap():
    entries=json.loads(nft('-j','list','table','inet',table))['nftables']
    return {x['counter']['name']:x['counter']['packets'] for x in entries if 'counter' in x}

subprocess.run(['ip','link','set','lo','up'],check=True)
renew=f'flush set inet {table} active\nadd element inet {table} active {{ "lo" timeout 15s }}\n'
nft('-f','-',script=ranges()+(renew if mode=='renew' else ''))
wall0=time.time();up0=time.monotonic()
before=snap();checks=0
with (logs/'echo.log').open('w') as capture:
    # Build tests/native/interval_echo.c as /mnt/pg-test/echo for this target.
    proc=subprocess.Popen(['/mnt/pg-test/echo','800'],stdout=capture,stderr=subprocess.STDOUT)
    try:
        end=up0+32
        while time.monotonic()<end:
            assert proc.poll() is None, 'echo process exited early'
            if mode!='steady':
                script=renew if mode=='renew' else ranges()
                if mode in ('check','commit'):nft('-c','-f','-',script=script)
                if mode!='check':nft('-f','-',script=script)
                checks+=1
            time.sleep(.10 if mode!='steady' else 1)
    finally:
        proc.terminate()
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
after=snap()
drift=(time.time()-wall0)-(time.monotonic()-up0)
result={'mode':mode,'operations':checks,'before':before,'after':after,'wall_minus_monotonic_seconds':drift}
(logs/'interval.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result),flush=True)
assert after['passed']-before['passed']>10000, result
assert abs(drift)<1, result
# The released path renews only the monotonic lease inside a stable slot.
if mode in ('steady','renew'):assert after['dropped']==before['dropped'],result
