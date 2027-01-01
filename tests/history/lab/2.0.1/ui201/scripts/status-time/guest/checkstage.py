if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
assert scene == 'live-status'
action=options[0]
stage=options[1]
if action=='timer':
 assert stage=='daily'
 start=int(time.time())+63
 stamp=lambda v:time.strftime('%H:%M:%S',time.gmtime(v+8*3600))
 payload={'schedule_enabled':1,'schedule_repeat':'daily','schedule_utc_offset':'+08:00','schedule_start':stamp(start),'schedule_end':stamp(start+60)}
 write('window',start=start,finish=start+60,settings=payload)
 apply(payload)
 print('window set',payload)
elif action=='change':
 assert stage in ['wrong-exit','fail','ok']
 flag(stage if stage!='ok' else '')
else:
 assert action=='read'
 st=rpc('status',{'overview':True})
 report(stage+'.version',[st.get('version'),st.get('package_release')],['2.0.1',2])
 rec={key:st.get(key)for key in ('version','package_release','enabled','mode','phase','enforcement','block_reasons','reason','stale','check_mode','last_connectivity_ok','last_probe_ok','observed_exit4','schedule')}
 for name,fields in [('heartbeat','connectivity_ok last_ok allowed stale checked_at'),('exit_check','outcome mismatch_pending ok ip'),('fast_watch','phase holding cause notice stale wait_remaining stable_elapsed stable_required')]:
  rec[name]={k:(st.get(name)or{}).get(k)for k in fields.split()}
 log=rpc('logs')
 history=[{k:item.get(k)for k in ('time','event','message','level')}for item in log.get('entries',[])]
 last=run('uci','get','proxy_guard.main.mode')
 paths=sample('phase-'+stage)
 write('stages',name=stage,mode=last,state=rec,history=history,paths=paths)
 expected=['silent']*4 if st.get('enforcement')=='blocked' else json.loads((D/'session-path').read_text())
 report(stage+'.path',paths,expected)
 print(stage,rec['mode'],rec['phase'],rec['enforcement'],rec['block_reasons'],paths)

