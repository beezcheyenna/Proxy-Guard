if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
fw,combo,scene,*options=sys.argv[1:]
assert (fw,combo) == ('ow25','pwxr')
def rpc(name='status',obj=None):
 return json.loads(run('ubus','-t','45','-S','call','proxy_guard',name,json.dumps(obj or {}),t=50))
def apply(change,mode='confirm',limit=105):
 event('set',action=mode,keys=list(change))
 uci({'main.'+k:v for k,v in change.items()},'proxy_guard')
 began=clock();requested=False;owned=None;doing=False;last=None
 while clock()<began+limit:
  try:
   obs=rpc('setup_info',{'ubus_rpc_session':'local'})
   tx=obs.get('transaction') or {}
   state=(tx.get('phase'),tx.get('verification'),obs.get('active_enabled'),(obs.get('last_result')or {}).get('phase'))
   if state!=last:
    write('setup',state=state,remaining=tx.get('remaining'));last=state
   if not tx:
    if doing:
     event('transaction:ended',result=state)
     if mode=='expiry':return
     raise RuntimeError('trial ended before confirmation '+str(state))
    if not requested:
     res=rpc('apply',{'confirm_flow':True})
     if res.get('ok'):
      requested=True;owned=res.get('transaction')
      if not res.get('confirmation_required'):return
     else:write('setup',apply_error=str(res.get('error',''))[:140])
   elif tx.get('phase')=='confirming':
    doing=True
    if mode=='expiry':time.sleep(.8);continue
    if tx.get('claimable'):
     data=rpc('setup_claim')
     if data.get('ok'):owned=data.get('transaction')
    auth=tx if tx.get('token')else owned
    if auth and auth.get('id')==tx.get('id') and auth.get('token') and tx.get('verification')!='unverified':
     res=rpc('setup_cancel'if mode=='cancel'else'setup_confirm',{'id':auth['id'],'token':auth['token']})
     if res.get('ok'):event('transaction:'+mode);return
     write('setup',confirm_error=str(res.get('error',''))[:140])
  except (json.JSONDecodeError,sp.TimeoutExpired)as exc:write('setup',error=type(exc).__name__)
  time.sleep(.65)
 raise TimeoutError('setup '+str(last))
def guard(**extra):
 opts=dict(enabled=1,setup_complete=1,mode='guard',check_mode='public',exit_check=0,proxy_client='auto',client_auto_ports=1,passwall_watch=1,passwall_log_watch=1,boot_guard=1,fast_wait_enabled=1,fast_wait_seconds=3,fast_stable_enabled=1,fast_stable_seconds=12,socks_port=1070,ipv6_protect=1,interfaces=['br-lan'],sources4=['10.77.0.0/24'],sources6=['fd77:88::/64'],local4=['10.77.0.0/24'],local6=['fd77:88::/64'],startup_grace=0)
 opts.update(extra);apply(opts)
def flag(name):
 (D/'condition').write_text(name);event('fixture:response',flag=name)

if __name__=='__main__':
 assert scene=='six-status'
 topo()
 panel=Panel()
 spec=panel.add(18341,'vless','tcp',False)
 assert client(combo,spec,'redirect')=='passwall'
 until(lambda:reachable('127.0.0.1',1070),60)
 guard(client_auto_ports=0,proxy_client='passwall',diagnostics_enabled=1,exit_check=1,expected_exit4='9.9.9.9')
 def live():
  s=rpc('status',{'overview':True})
  return (s.get('exit_check')or{}).get('outcome')=='match' and (s.get('fast_watch')or{}).get('phase')=='normal'
 until(live,105,1)
 event('exit:ok')
