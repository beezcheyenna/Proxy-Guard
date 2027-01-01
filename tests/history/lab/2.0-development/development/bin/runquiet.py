if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import traceback
fw,ncpu,kind=sys.argv[1:4];assert fw in ('ow24','ow25')and ncpu in('1','2','4')and kind in ('matrix','lanes','cost','idle','compare','census','repeat','detail','hot')
base=PREP/(fw+'-perf.qcow2')
assert sha(base)==json.load(open(base.with_suffix('.json')))['sha256']
g=Guest(fw,kind+ncpu,base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=int(ncpu),mem=1536,bucket='quiet')
assert ncpu=='2' and kind=='repeat'
img=g.w/'evidence.raw';stage=g.w/'input';stage.mkdir()
g.rec.update(cpu=int(ncpu),test=kind,base_sha256=sha(base))
for f in ['pw.py','bench.py',kind+'.py','offline.py']:
 src=P(os.environ['S'])/f
 if f=='bench.py':
  body=src.read_text()
  a=" until(ok,75,'healthy '+which,.5)\n s=state();assert s['enforcement']=='allowing',s.get('enforcement')"
  b=''' def consistent():
  if not ok():return False
  s=state()
  if s.get('enforcement')=='allowing' and ok():return s
  print('pending live enforcement',which,s.get('enforcement'),flush=True)
  return False
 s=until(consistent,75,'healthy and allowing '+which,.5)
 assert s['enforcement']=='allowing' and ok(),s.get('enforcement')'''
  assert body.count(a)==1
  body=body.replace(a,b)
  note='''def record_memory(stage,pids):
 data={}
 for role,proc in pids.items():
  pid=str(proc[0])
  d=Path('/proc')/pid
  fields={}
  for path in ('smaps_rollup','smaps','status'):
   try:
    lines=(d/path).read_text().splitlines()
   except OSError:continue
   for l in lines:
    k,v,z=l.partition(':')
    if k in ['Pss','Rss','Private_Clean','Private_Dirty','VmRSS','RssAnon','RssFile']:
     fields[k]=fields.get(k,0)+int(z.split()[0])
   if fields:fields['source']=path;break
  data[role]=fields
 line('resident.jsonl',dict(stage=stage,fields=data))
'''
  body=body.replace('def window(tag,seconds,setup):',note+'def window(tag,seconds,setup):')
  anchor=" line('metrics.jsonl',result);print(json.dumps(result,ensure_ascii=False),flush=True)"
  assert body.count(anchor)==1
  body=body.replace(anchor,anchor+"\n record_memory(tag,b['r'])")
  compile(body,str(src),'exec')
  (stage/f).write_text(body)
 else:shutil.copyfile(src,stage/f)
 shutil.copyfile(stage/f,g.ev/f)
with img.open('xb')as fp:fp.truncate(140*2**20)
run('mkfs.ext4','-Fq','-m0','-d',stage,'-L','PGEVIDENCE',img);evidence(g,img)
try:
 phase(g,'boot');g.boot();init(g)
 g.do('set -e;test -f /.proxy-guard-test-root;test -f /etc/pgvm-fixture;cp /mnt/pg-evidence/offline.py /tmp/pg_latest_fixture.py;cat /proc/cpuinfo |grep processor;cat /sys/devices/system/cpu/online;cat /proc/uptime;df -h /;ubus -S call service list \'{"name":"proxy-guard"}\'','deploy.log')
 g.do('set -e; n=0; cat /proc/uptime; while [ ! -d /sys/class/net/br-lan/bridge ] || ! ip -4 addr show dev br-lan | grep -q "inet ";do n=$((n+1));[ "$n" -lt 39 ];sleep 1;done; cat /proc/uptime; ip addr show dev br-lan; test -z "$(ip route show default)"','ready.txt',65)
 step(g,'client','PG_TEST_FIXTURE_HTTPS_KEY=ecdsa-p256 python3 -B -u /tmp/pg_latest_fixture.py configure pwx',260)
 if kind in ('matrix','repeat'):modes=['startup','idle','web','public','lite']
 elif kind=='idle':modes=['startup','idle']
 else:modes=['startup',kind]
 for name in modes:
  if name=='idle':g.do('cat /proc/uptime; sleep 75; cat /proc/uptime','settled.txt',100)
  step(g,name,'PYTHONPATH=/mnt/pg-test/tests python3 -B -u /mnt/pg-evidence/'+kind+'.py '+fw+' '+name+' '+ncpu,450)
 g.rec['ok']=True
except BaseException as exc:
 g.rec.update(error=str(exc),failure_phase=g.rec.get('phase'));traceback.print_exc()
finally:
 try:step(g,'end','cp -r /var/run/proxy-guard /mnt/pg-evidence/final;cat /proc/uptime;df -h / /mnt/pg-evidence;logread|tail -15;sync',40)
 except BaseException as e:g.rec['end_error']=str(e)
 g.stop()
 try:export(g,img)
 except BaseException as e:g.rec['export_error']=str(e);g.rec['ok']=False
 g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec.get('ok'),g.rec.get('error',''),g.rec.get('powered_off'),flush=True)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
