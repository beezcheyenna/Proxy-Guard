#!/usr/bin/env python3
"""Native schedule interval comparison in a fresh, offline OpenWrt VM."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections
import json
import os
from pathlib import Path
import subprocess
import sys
import time

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
assert not subprocess.check_output(['ip','route','show','default']).strip()
mode=sys.argv[1]
assert mode in ('steady','check','commit')
env={**os.environ,'TZ':'UTC0'}
table='pg_lab_schedule'
def nft(*args,script=None):
    return subprocess.run(['nft',*args],input=script,text=True,capture_output=True,env=env,check=True).stdout

nft('-f','-',script=f"""table inet {table} {{
 set intervals {{ typeof meta time; flags interval; }}
 counter passed {{ }}
 counter dropped {{ }}
 chain slot {{
  meta time @intervals counter name passed return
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
nft('-f','-',script=ranges())
logs=Path('/mnt/pg-evidence')
wall0=time.time();up0=time.monotonic()
before=snap();checks=0
with (logs/'echo.log').open('w') as capture:
    proc=subprocess.Popen(['/mnt/pg-test/echo','800'],stdout=capture,stderr=subprocess.STDOUT)
    try:
        end=up0+32
        while time.monotonic()<end:
            assert proc.poll() is None, 'echo process exited early'
            if mode!='steady':
                script=ranges()
                nft('-c','-f','-',script=script)
                if mode=='commit':nft('-f','-',script=script)
                checks+=1
            time.sleep(.10 if mode!='steady' else 1)
        after=snap()
    finally:
        proc.terminate()
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
drift=(time.time()-wall0)-(time.monotonic()-up0)
result={'mode':mode,'operations':checks,'before':before,'after':after,'wall_minus_monotonic_seconds':drift}
assert after['passed']-before['passed']>10000, result
assert abs(drift)<1, result
(logs/'interval.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result),flush=True)
