if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pw import *
import hashlib,statistics,fcntl
cpu=int(sys.argv[3])
assert os.cpu_count()==cpu
hz=os.sysconf('SC_CLK_TCK')
roles=('daemon','fast_watch','heartbeat_watch','supervisor')
def procrow(pid):
 try:
  q=Path('/proc')/str(pid)
  arr=(q/'stat').read_text().rsplit(') ',1)[1].split()
  rss=int(arr[21])*os.sysconf('SC_PAGESIZE')//1024
  return [int(pid),int(arr[19]),int(arr[11])+int(arr[12]),int(arr[13])+int(arr[14]),rss]
 except (OSError,ValueError,IndexError):return None
def current():
 r={}
 for k in roles:
  v=text(k+'.pid') or ''
  if v.isnumeric() and (row:=procrow(v)):r[k]=row
 return r
def setup_pid():
 try:return json.loads(run('ubus','-S','call','service','list','{"name":"proxy-guard-setup"}'))['proxy-guard-setup']['instances']['instance1']['pid']
 except Exception:return None
def startup():
 fs=json.load(open('/mnt/pg-test/runtime-manifest.json'))['files']
 assert len(fs)==101 and all(hashlib.sha256(Path(k).read_bytes()).hexdigest()==v for k,v in fs.items())
 assert run('uci','get','proxy_guard.main.enabled').strip()=='0'
 if run('uci','-q','get','passwall.@global_forwarding[0].use_nft',check=False).strip()!='1':
  run('uci','set','passwall.@global_forwarding[0].use_nft=1');run('uci','commit','passwall');run('/etc/init.d/passwall','restart');time.sleep(3)
 until(lambda:len(current())==4,25,'four processes',.4)
 s=state()
 assert s['enforcement']=='off'
 dump('boot.json',dict(online=cpu,hz=hz,roles=current(),setup=setup_pid(),kernel=run('uname','-r'),status=s,files=len(fs)))
 print('fixture',fw,cpu,len(fs),current(),setup_pid(),flush=True)
def take_reading(setup):
 t=now();stat=Path('/proc/stat').read_text().splitlines()
 ticks=list(map(int,stat[0].split()[1:9]))
 forks=int(next(s for s in stat if s.startswith('processes ')).split()[1])
 mem={a.split(':',1)[0]:int(a.split()[1]) for a in Path('/proc/meminfo').read_text().splitlines()if a.startswith(('MemAvailable:','MemFree:','Slab:'))}
 r=current()
 if setup and (row:=procrow(setup)):r['setup']=row
 ss=read('status.json');fast=read('fast.json')
 return dict(t=t,tot=ticks,forks=forks,mem=mem,r=r,probe=ss.get('last_probe_id'),healthy=ss.get('last_probe_ok'),enabled=ss.get('enabled'),phase=ss.get('phase'),fast=fast.get('phase'),holding=fast.get('holding'),running=ss.get('probe_running'),check=ss.get('check_mode'),me=procrow(os.getpid()))
def window(tag,seconds,setup):
 a=take_reading(setup);rows=[a]
 for j in range(1,seconds+1):
  time.sleep(max(.001,a['t']+j-now()));rows.append(take_reading(setup))
 b=rows[-1];elapsed=b['t']-a['t']
 parts={};unstable=[]
 for key in set(a['r'])|set(b['r']):
  if not all(key in it['r'] and it['r'][key][:2]==a['r'].get(key,[])[:2] for it in rows):unstable.append(key);continue
  aa=a['r'][key];bb=b['r'][key]
  parts[key]=[round((bb[ix]-aa[ix])/hz/elapsed*100,3)for ix in (2,3)]
 ticks=[y-x for x,y in zip(a['tot'],b['tot'])]
 busy=sum(ticks[:3]+ticks[5:7])
 result=dict(tag=tag,seconds=elapsed,samples=len(rows),percent_vm=round(busy/sum(ticks)*100,3),one_core_vm=round(busy/hz/elapsed*100,3),pg=round(sum(sum(u)for u in parts.values()),3),p=parts,unstable=unstable,nproc=round((b['forks']-a['forks'])/elapsed,3),rss=statistics.median(sum(v[-1]for v in r['r'].values())for r in rows),avail=statistics.median(r['mem']['MemAvailable']for r in rows),sample_overhead=round((b['me'][2]-a['me'][2])/hz/elapsed*100,3),phases=sorted({str(r['phase'])for r in rows}),fast=sorted({str(r['fast'])for r in rows}),modes=sorted({str(r['check'])for r in rows}),ok=sum(r['healthy'] is True for r in rows),held=sum(r['holding'] is True for r in rows),pids=[a['probe'],b['probe']],start=a['t'],end=b['t'])
 line('samples.jsonl',dict(tag=tag,rows=rows))
 line('metrics.jsonl',result);print(json.dumps(result,ensure_ascii=False),flush=True)
 return result
def idle():
 setup=setup_pid()
 for n in range(2):
  if n:run('/etc/init.d/proxy-guard','start')
  until(lambda:len(current())==4,25,'active');time.sleep(3)
  assert not read('status.json').get('enabled')
  window('disabled'+str(n),20,setup)
  run('/etc/init.d/proxy-guard','stop');start=now()
  until(lambda:not current(),20,'all four process exits',.2)
  line('stops.jsonl',dict(poll_s=.2,confirmed_in=now()-start));time.sleep(2)
  assert not current(),current()
  window('stopped'+str(n),20,setup)
 run('/etc/init.d/proxy-guard','start');until(lambda:len(current())==4,25,'active')
def ready(which):
 def ok():
  v=read('status.json')
  return v.get('check_mode')==which and v.get('last_probe_ok') and not v.get('blocked') and not read('fast.json').get('holding')
 until(ok,75,'healthy '+which,.5)
 s=state();assert s['enforcement']=='allowing',s.get('enforcement')
 dump(label+'-status.json',s)
def active(tag):
 if tag=='web':
  prep()
  h.apply({'interval':'10','timeout':'4','fail_threshold':'3','recover_threshold':'2','debug':'0'})
 elif tag=='public':
  h.apply({'check_mode':'public','public_hb_interval':'3','public_hb_timeout':'2','public_hb_fail':'2','public_hb_recover':'2'})
 elif tag=='lite':
  h.apply({'check_mode':'web','passwall_watch':'0','passwall_log_watch':'0','boot_guard':'0'})
 ready('public' if tag=='public'else'web')
 time.sleep(2)
 setup=setup_pid()
 for i in range(2):window(tag+str(i),22,setup)
 flow(True,'after-'+tag)
