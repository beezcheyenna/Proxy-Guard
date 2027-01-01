if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
base=P('/etc/proxy-guard/setup');runtime=P('/var/run/proxy-guard')
def read(p):
 try:return json.loads(p.read_text())
 except:return {}
def look(o,*keys):
 return {k:o.get(k)for k in keys if k in o}
end=clock()+900;last=None;l=0
while not P('/tmp/pg-observe-stop').exists() and clock()<end:
 try:
  tx=read(base/'pending.json');live=read(runtime/'status.json')
  raw=P('/etc/config/proxy_guard').read_bytes()
  current={'sha':hashlib.sha256(raw).hexdigest(),'tx':look(tx,'phase','deadline','reason'),'live':look(live,'enabled','mode','phase','reason','enforcement','last_probe_ok'),'queued':(runtime/'setup-apply-request').exists(),'dispatch':(runtime/'setup-apply-request.running').exists()}
  if current!=last or clock()-l>=4:
   l=clock()
   info={}
   for call in ('status','setup_info'):
    try:
     out=json.loads(run('ubus','-t','5','call','proxy_guard',call,t=9))
     info[call]=look(out,'ok','enabled','mode','enforcement','reason','active_enabled','wizard_complete','phase','stale')
     for k in ('transaction','last_result','udp'):
      if isinstance(out.get(k),dict):info[call][k]=look(out[k],'phase','result','ok','reason','remaining_ms','verification','executed','skipped','outcome','enabled')
    except Exception as e:info[call]={'failed':str(type(e))}
   procs=[]
   for f in P('/proc').glob('[0-9]*/comm'):
    try:
     nm=f.read_text().strip()
     if nm.startswith(('proxy-guard','ucode','rpcd','uhttpd')):
      stat=(f.parent/'stat').read_text().rsplit(')',1)[-1].split()
      procs.append([nm,int(f.parent.name),int(stat[11])+int(stat[12]),int(stat[21])])
    except:pass
   write('monitor7',snapshot=current,at=l,wall=time.time(),rpc=info,uci={k:run('uci','-q','get','proxy_guard.main.'+k,strict=False,t=4) for k in ('enabled','mode','socks_port','udp_port','udp_check','check_mode','proxy_client','setup_complete')},app=procs)
   last=current
 except Exception as ex:write('monitor7-err',msg=str(type(ex)))
 time.sleep(.28)

