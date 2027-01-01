"""Private isolated guest fixture. No product edits; only disabled settings in UCI."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import sys
assert Path('/etc/pgvm-fixture').exists() and Path('/.proxy-guard-test-root').exists()
sys.path.insert(0,'/mnt/qa/guest')
from netlab import *
if sys.argv[1]=='seed':
    typ=sys.argv[2]
    assert typ in ['schedule','udp','both']
    settings=dict(enabled=0,mode='guard',setup_complete=1,check_mode='public',proxy_client='auto',passwall_watch=1,passwall_log_watch=1,boot_guard=1,client_auto_ports=1,socks_port=1070,ipv6_protect=1,interfaces=['br-lan'],local4=['10.77.0.0/24'],local6=['fd77:88::/64'],sources4=['10.77.0.0/24'],sources6=['fd77:88::/64'],schedule_enabled=0,udp_check=0,fast_wait_seconds=3,fast_stable_seconds=12,startup_grace=0)
    if typ in ['schedule','both']:settings.update(schedule_start='10:10:10',schedule_end='10:10:10',schedule_repeat='daily',schedule_utc_offset='+08:00')
    if typ in ['udp','both']:settings.update(udp_server='9.9.9.9',udp_port=0)
    uci({'main.'+key:v for key,v in settings.items()},'proxy_guard')
    assert all(run('uci','get','proxy_guard.main.'+k)==str(v)for k,v in settings.items()if not isinstance(v,list))
    (O/'ui4seed.json').write_text(json.dumps(settings))
    sys.exit(0)
scenario=sys.argv[1]
assert scenario in ['ui-swap4','ui-retain4']
assert not run('ip','-n','labwan','route','show','default')
assert not run('ip','-n','labwan','-6','route','show','default')
sender=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','385'],O/'sender4.log')
start0=clock()
(O/'watch4.ready').touch()
last=None;changes=0;flagged=False
try:
 while clock()-start0<360 and not(D/'ui4-stop').exists():
    mode=run('uci','-q','get','proxy_guard.main.check_mode',strict=False)
    if mode in ('web','public')and mode!=last:
       changes+=1
       write('ui4-modes',mode=mode,stage=changes,wall=time.time())
       last=mode
    if scenario=='ui-swap4':
       bad=changes==1 and clock()-start0>=17
       if bad!=flagged:
          (D/'condition').write_text('fail'if bad else '')
          write('ui4-flag',fail=bad,wall=time.time())
          flagged=bad
    try:
       state=json.loads(run('ubus','-S','-t','4','call','proxy_guard','status',t=6))
       heartbeat=state.get('heartbeat')or {}
       write('ui4-state',wall=time.time(),heartbeat={k:heartbeat.get(k) for k in ['phase','checked_at','last_ok','connectivity_ok']},**{k:state.get(k) for k in ('enabled','check_mode','phase','enforcement','block_reasons','reason','last_probe_at','last_connectivity_ok','last_https_at','last_https_ok','passwall_path_pending','sampled_at')})
    except Exception as e:write('ui4-read-error',kind=type(e).__name__)
    time.sleep(.57)
finally:
 (D/'condition').write_text('')
 (D/'stop').touch()
 sender.wait(timeout=17)
 write('ui4-end',rc=sender.returncode,seen=changes)
 assert sender.returncode==0

