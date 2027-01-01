if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,subprocess as sp,time,json,os
from pathlib import Path as P
assert os.geteuid()==0 and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
E=P('/mnt/pg-evidence');R=P('/var/run/proxy-guard')
assert E.is_mount()
def call(*args):return sp.check_output(args,text=True,timeout=28)
assert sorted(x.split()[0]for x in call('ip','netns','list').splitlines())==['pglan','pgwan']
assert not any('dev pgwan0'not in x for x in call('ip','route','show','default').splitlines())
client=sys.argv[1]
assert client in ('passwall2','passwall')
src=P('native_log_recovery_setup.py').read_text()
mark=" rpc('uci','set',"
assert src.count(mark)==1
src=src.replace(mark," vals.update(check_mode='public',exit_provider='public',debug='0',udp_check='1',udp_server='9.9.9.9',udp_port='53',udp_timeout='2',udp_query='one.test',fail_threshold='1',recover_threshold='1')\n"+mark)
(E/'setup-check.py').write_text(src)
sp.run(['python3','-B',str(E/'setup-check.py'),client,str(E/'udp-bootstrap')],check=True,timeout=190)
def snapshot():
 s=json.loads(call('ubus','-S','call','proxy_guard','status'))
 r={k:s.get(k)for k in ('phase','reason','enforcement','last_probe_id','last_probe_ok','udp_probe','exit_check')}
 r.update(up=round(time.monotonic(),3),hb=(s.get('heartbeat')or{}).get('last_ok'))
 with (E/'udp-observed.jsonl').open('a')as f: print(json.dumps(r,ensure_ascii=False),file=f)
 return r
def wait(fn,duration):
 end=time.monotonic()+duration
 while time.monotonic()<end:
  s=snapshot()
  if fn(s):return s
  time.sleep(.45)
 raise AssertionError(repr(s)[:500])
def ready(s):return s['enforcement']=='allowing' and s['last_probe_ok'] and (s['udp_probe']or{}).get('ok')
baseline=wait(ready,160)
def nft(*args):return call('ip','netns','exec','pgwan','nft',*args)
assert 'pg_udp_fixture'not in nft('list','tables')
nft('add table inet pg_udp_fixture; add chain inet pg_udp_fixture input { type filter hook input priority -299; policy accept; }; add rule inet pg_udp_fixture input ip daddr 9.9.9.9 udp dport 53 counter drop')
try:
 failed=wait(lambda s:s['enforcement']=='blocked' and s['last_probe_id']!=baseline['last_probe_id'] and (s['udp_probe']or{}).get('code')=='udp_reply'and s['hb']and (s['exit_check']or{}).get('ok'),65)
 (E/'udp-packets.txt').write_text(nft('list','table','inet','pg_udp_fixture'))
finally:nft('delete','table','inet','pg_udp_fixture')
restored=wait(ready,140)
lines=[json.loads(l) for l in (R/'events.jsonl').read_text().splitlines()if l.strip()]
events=[e for e in lines if (e.get('details')or{}).get('probe')==failed['last_probe_id']]
probe=[e for e in events if e.get('event')=='probe']
assert probe and not failed['last_probe_ok']
summary=dict(baseline=baseline,failed=failed,restored=restored,events=events,udp_in_probe=any('udp' in str(e).lower() for e in probe))
(E/'udp-detail.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False))
print('Captured',failed['last_probe_id'],failed['udp_probe']['code'],'udp_in_probe',summary['udp_in_probe'],'returned',restored['enforcement'])
