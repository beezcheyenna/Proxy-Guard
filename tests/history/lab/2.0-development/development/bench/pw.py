"""Only for private disposable guest fixtures. Preserve installed application code and reference tests."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import os,sys,subprocess as sp,time,threading,json,socket,traceback,signal,concurrent.futures
assert Path('/etc/pgvm-fixture').exists() and Path('/.proxy-guard-test-root').exists()
E=Path('/mnt/pg-evidence'); R=Path('/var/run/proxy-guard')
fw,label=sys.argv[1:3]
assert fw in ('ow24','ow25') and E.is_mount()
import native_heartbeat_api as h
run=h.run;now=time.monotonic;state=h.state
assert 'pgwan' in run('ip','netns','list') and 'pglan' in run('ip','netns','list')
for af,ip in [('-4','10.88.0.2'),('-6','fd88::2')]:
 for row in run('ip',af,'route','show','default').splitlines():assert 'pgwan0' in row and ip in row,row
assert '9.9.9.9' in run('ip','netns','exec','pgwan','ip','address','show','lo')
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

from native_log_gap import data as flow
def stable(tag,delay=135):
 def current():
  x=sample(tag)
  if x['fast']['all_up']!=True or x['fast']['holding'] or x['work']['passwall_path_pending'] or not x['work']['last_probe_ok']:return False
  s=save_call(tag)
  return s if s.get('enforcement')=='allowing' else False
 return until(current,delay,tag,.55)
def prep():
 event('client-active')
 code=sp.run(['python3','-B','/mnt/pg-test/tests/native_log_recovery_setup.py','passwall',str(E/'setup-window')],timeout=155)
 assert code.returncode==0,'unable to enable fixture'
 event('config-accepted')
 h.apply({'fast_wait_enabled':'0','fast_stable_enabled':'0','passwall_log_interval':'1','self_heal':'0','udp_check':'0','exit_check':'0','fail_threshold':'1','recover_threshold':'1','interval':'5','debug':'1'})
 before=stable('baseline')
 flow(True,'initial')
 nft('ready')
 event('baseline-ready',phase=before.get('phase'))
def run_case(fn):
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

