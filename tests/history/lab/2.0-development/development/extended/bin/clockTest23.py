if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from schedulefix2 import *
import schedulefix2 as delegate
import base64,shlex
w=P(os.environ['W']);assert w.name=='clean17'
fw=sys.argv[1]
assert fw in ('ow24','ow25')
def watched(g,name,cmd,limit=550):
 if name=='test':
  f=w/'bin/independentClock23.py'
  data=base64.b64encode(f.read_bytes()).decode()
  step(g,'stage-observer','echo '+data+'|base64 -d >/tmp/observer.py;echo "'+sha(f)+'  /tmp/observer.py"|sha256sum -c -')
  g.rec['observer']=sha(f)
  cmd='python3 -Bu /tmp/observer.py >/tmp/obs-log 2>&1 & pid=$!; ( export PYTHONPATH=$PWD; '+cmd+' ); rc=$?; kill "$pid"; wait "$pid" || :;exit "$rc"'
 return step(g,name,cmd,limit)
delegate.step=watched
g=execute(fw,'schedule_client','pwx')
assert g.rec['stopped']and g.rec['powered_off']and not g.rec['status']
d=g.ev/'evidence'
s=[json.loads(x)for x in (d/'independent-clock.jsonl').read_bytes().splitlines()if x.endswith(b']')]
events=[json.loads(x)for x in (d/'schedule-states.jsonl').read_bytes().splitlines()]
assert len(s)>750 and len(events)>25
peak=max(y[1]-x[1]for x,y in zip(s,s[1:]))
clock=[(x['wall'],y['wall'],max((q[1]-p[1]for p,q in zip(s,s[1:])if q[0]>=x['wall']and p[0]<=y['wall']),default=0))for x,y in zip(events,events[1:])if y['case']==x['case']]
cut=max(clock,key=lambda t:t[1]-t[0])
report=dict(run=g.id,passed=g.rec['ok'],sample_count=len(s),independent_max_s=round(peak,3),status_max_s=round(cut[1]-cut[0],3),corresponding_max_s=round(cut[2],3),independent_cpu_s=s[-1][2],start=s[0][0],end=s[-1][0],monitor=sha(d/'independent-clock.jsonl'),status=sha(d/'schedule-states.jsonl'),observer=sha(w/'bin/independentClock23.py'))
save(g.ev/'clock.json',report)
print('SIMULTANEOUS',g.id,report['passed'],report['independent_max_s'],report['status_max_s'],report['corresponding_max_s'])
sys.exit(int(not g.rec['ok']))
