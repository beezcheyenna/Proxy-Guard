if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
assert scene == 'live-status'
action=options[0]
stage=options[1]
if action=='timer':
 assert stage=='daily'
 start=int(time.time())+42
 stamp=lambda v:time.strftime('%H:%M:%S',time.gmtime(v+8*3600))
 payload={'schedule_enabled':1,'schedule_repeat':'daily','schedule_utc_offset':'+08:00','schedule_start':stamp(start),'schedule_end':stamp(start+60)}
 write('window',start=start,finish=start+60,settings=payload)
 apply(payload)
 print('window set',payload)
elif action=='change':
 assert stage in ['wrong-exit','ok']
 flag(stage if stage!='ok' else '')
else:
 assert action=='read'
 st=rpc('status',{'overview':True})
 ex=st.get('exit_check',{})
 log=rpc('logs')
 last=[dict(time=x['time'],message=x['message']) for x in log.get('entries',[]) if 'IPv4'in x.get('message','') or '定时'in x.get('message','')]
 write('observations',stage=stage,exit_check=ex,events=last,schedule=st.get('schedule'))
 print('read',stage,ex.get('outcome'),len(last))
