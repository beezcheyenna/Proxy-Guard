if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
import suite as s
def view(name):
 a=s.rpc('status');b=s.rpc('status',{'overview':True})
 (O/(name+'.json')).write_text(json.dumps({'full':a,'overview':b},ensure_ascii=False))
 for key,obj in [('all',a),('overview',b)]:
  u=obj.get('udp_probe')or{}
  s.report(name+'.'+key+'.version',[obj.get('version'),obj.get('package_release')],['2.0.0',7])
  s.report(name+'.'+key+'.udp',[u.get('enabled'),bool(u.get('skipped')),u.get('ok')],[True,name=='skip',{'pass':True,'fault':False}.get(name)])
  write('udp7',mode=name,kind=key,probe=u,phase=obj.get('phase'),enforcement=obj.get('enforcement'),reasons=obj.get('block_reasons'))
def body(mode):
 s.options=['vless','tcp'];s.scene='web'
 if mode=='pending':
  for name in ('proxy-guard-setup','proxy-guard'):run('/etc/init.d/'+name,'stop',strict=False)
  uci({'main.enabled':'1','main.mode':'monitor','main.setup_complete':'1','main.udp_check':'1','main.udp_server':'9.9.9.9','main.udp_query':'udp.test'},'proxy_guard')
  time.sleep(1)
  view('pending');return
 s.expected,s.panel,s.app=s.setup()
 s.guard(udp_check=1,udp_server='9.9.9.9',udp_query='udp.test',udp_timeout=2,check_mode='web',targets=['https://one.test/health|204','https://two.test/health|204'],interval=5,timeout=2,fail_threshold=2,recover_threshold=2)
 s.gate('udp-healthy','allowing',s.expected,100)
 view('pass')
 if mode in ('skip','fault'):
  s.flag('fail'if mode=='skip'else'udp-off')
  s.gate('udp-'+mode,'blocked',['silent']*4,83)
  until(lambda:(s.rpc().get('udp_probe')or{}).get('skipped')if mode=='skip'else (s.rpc().get('udp_probe')or{}).get('ok')==False,34,.55)
  view(mode)
 (D/'session-path').write_text(json.dumps(s.expected))
def finish(mode):
 if mode!='pending':
  view(mode)
  s.expected=json.loads((D/'session-path').read_text())
  s.flag('');s.gate('recovery','allowing',s.expected,106);view('pass')
 s.diagnostics()
if __name__=='__main__':
 mode=sys.argv[4]
 event('udp-'+sys.argv[3],mode=mode,wall=time.time())
 if sys.argv[3]=='before':body(mode)
 else:finish(mode)

