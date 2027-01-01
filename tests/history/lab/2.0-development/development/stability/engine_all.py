"""Only for private disposable guest fixtures. Preserve installed application code and reference tests."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import os,sys,subprocess as sp,time,threading,json,socket,traceback,signal,concurrent.futures
assert Path('/etc/pgvm-fixture').exists() and Path('/.proxy-guard-test-root').exists()
E=Path('/mnt/pg-evidence'); R=Path('/var/run/proxy-guard')
fw,label=sys.argv[1:3]
assert fw in ('ow24','ow25','im24','im25','is24','is25') and E.is_mount()
import native_heartbeat_api as h
run=h.run;now=time.monotonic;state=h.state
assert not run('ip','-4','route','show','default').strip() and not run('ip','-6','route','show','default').strip()
def line(where,row):
 with (E/where).open('a') as f:f.write(json.dumps(row,ensure_ascii=False,separators=(',',':'))+'\n')
def dump(where,row):(E/where).write_text(json.dumps(row,ensure_ascii=False,indent=2)+'\n')
def read(name):
 try:return json.loads((R/name).read_text())
 except (FileNotFoundError,ValueError):return {}
def text(name):
 try:return (R/name).read_text().strip()
 except (FileNotFoundError,ValueError):return None
def event(what,**kw):
 row={'t':now(),'wall':time.time(),'event':what,**kw}
 line('events.jsonl',row);print(json.dumps(row,ensure_ascii=False)[:420],flush=True)
 return row['t']
def until(pred,seconds=40,description='condition',delay=.25):
 limit=now()+seconds
 while now()<limit:
  value=pred()
  if value:return value
  time.sleep(delay)
 raise AssertionError('timeout '+description)
def info():
 return json.loads(run('ubus','-S','call','proxy_guard','setup_info','{"ubus_rpc_session":"local"}'))
def save_call(tag):
 s=state()
 line('rpc.jsonl',dict(tag=tag,t=now(),wall=time.time(),status=s))
 return s
def take(obj,keys):return {k:obj.get(k) for k in keys.split()}
def sample(tag='poll'):
 s=read('status.json'); f=read('fast.json');hb=read('heartbeat.json')
 row=dict(tag=tag,t=now(),wall=time.time(),generation=text('control-generation'),pids={k:text(k+'.pid') for k in ['daemon','fast_watch','heartbeat_watch','supervisor']},work=take(s,'phase reason enabled mode check_mode updated_uptime probe_waiting last_probe last_probe_id last_probe_ok last_attempt_uptime probe_running next_probe schedule_recheck passwall_path_pending blocked'),
  hb=take(hb,'phase allowed checked_uptime started_uptime curl_code http_code next_probe successes failures'),hb_health=read('heartbeat-health.json'),health=read('worker-health.json'),
  fast=take(f,'phase updated_uptime log_pending log_watch tcp udp dns all_up holding trip generation stale gate_ok'),
  hold=read('recovery-hold.json'),supervision=read('supervision.json'))
 line('samples.jsonl',row)
 return row
def nft(tag):
 result=sp.run(['nft','-a','-j','list','table','inet','proxy_guard'],capture_output=True,text=True,timeout=8)
 value={} if result.returncode else json.loads(result.stdout)
 line('nft.jsonl',dict(tag=tag,t=now(),error=result.stderr,rules=value))
 return value
def streams(tag,expected=None):
 def one(pair):
  fam,protocol=pair
  t=now();result=sp.run(['ip','netns','exec','hblan','python3','-B','/tmp/heartbeat_network_fixture.py','probe',fam,protocol],timeout=7,capture_output=True)
  return dict(traffic=protocol+fam,t=t,end=now(),ok=result.returncode==0,err=result.stderr.decode()[-240:])
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:rows=list(ex.map(one,[(f,p) for f in ('4','6') for p in ('tcp','udp')]))
 line('wire.jsonl',dict(tag=tag,rows=rows))
 if expected is not None:assert all(r['ok']==expected for r in rows),(tag,rows)
 return rows
def setup():
 h.uci({'enabled':'0'})
 run('/etc/init.d/proxy-guard','stop')
 run('python3','-B','/tmp/heartbeat_network_fixture.py','setup')
 until(lambda: all(r['ok'] for r in streams('fixture-ready')),14,'private IPv4/IPv6 TCP/UDP')
 h.start_probe_fixture()
 event('fixture-ready')
 h.COUNTS.clear();h.PGHB_CALLS.clear()
def enable(overrides=None):
 opts={'enabled':'1','mode':'guard','setup_complete':'1','interfaces':'hb-in','sources4':'198.19.231.0/24','sources6':'2001:db8:231::/64','local4':'198.19.231.0/24','local6':'fd00::/64','ipv6_protect':'1','proxy_ports':'19080','passwall_watch':'0','client_auto_ports':'0','proxy_client':'auto','socks_port':'19080','startup_grace':'0','self_heal':'0','exit_check':'0','interval':'5','timeout':'2','fail_threshold':'1','recover_threshold':'1','check_mode':'public','public_hb_timeout':'2','public_hb_interval':'3','public_hb_fail':'2','public_hb_recover':'1','api_enabled':'0','schedule_enabled':'0','udp_check':'0','debug':'1'}
 opts.update(overrides or {})
 script='delete proxy_guard.main\nset proxy_guard.main=proxy_guard\n'+''.join("set proxy_guard.main.%s='%s'\n"%(k,v) for k,v in opts.items())
 script+="add_list proxy_guard.main.targets='https://web-one.test/generate_204|204'\nadd_list proxy_guard.main.targets='https://web-two.test/generate_204|204'\ncommit proxy_guard\n"
 event('uci-commit-begin')
 sp.run(['uci','batch'],input=script,text=True,check=True)
 h.confirm_change(trace=E/'initial-confirm.jsonl')
 event('uci-confirmed')
 (E/'initial.uci').write_text(run('uci','export','proxy_guard'))
def cleanup():
 dump('requests.json',{'received':h.COUNTS,'pghb':[(t,path,kind) for (t,path,nonce,kind) in h.PGHB_CALLS]})
 run('python3','/tmp/heartbeat_network_fixture.py','cleanup',check=False)
def run_case(fn,net=True):
 try:
  result=fn()
  dump('summary.json',dict(fw=fw,label=label,finished=True,result=result))
  event('completed')
 except BaseException as e:
  traceback.print_exc()
  try:sample('error');save_call('error');nft('error')
  except Exception:pass
  dump('summary.json',dict(fw=fw,label=label,finished=False,error=str(e)[:1400]))
  raise
 finally:
  if net:cleanup()

