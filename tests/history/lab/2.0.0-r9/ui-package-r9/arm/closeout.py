if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,time
assert __debug__ and P.cwd().name=='arm'
def allmeta():
 for case in P('runs').glob('*/case.json'):
  meta=json.loads(case.read_text())
  yield meta,meta[meta['fw']]
samples=list(allmeta())
assert len(samples)>=8
groups=[m['code'] for m,r in samples]
calls=[]
actual=[]
for line in P('../logs/vm.jsonl').read_text().splitlines():
 s=json.loads(line)
 if s.get('run') in groups:calls.append(s)
actual=[s for s in calls if s['event']=='boot']
assert len(actual)==len(samples)
pids={r['pid'] for _,r in samples}
assert {s['pid'] for s in actual}==pids
assert {s['pid'] for s in calls if s['event']=='exited'}==pids
for meta,r in samples:
 assert r['exit']==0
 assert not P('/proc',str(r['pid'])).exists() or not P('/proc',str(r['pid']),'comm').read_text().startswith('qemu')
 assert not P('../staging',r['slot']).exists()
 assert r['base_before']==r['base_after']
peak=max(len({p for p,_ in s['pids']} & pids)for s in calls)
assert peak<=1
peakall=max(s['count']for s in calls);assert peakall<=8
P('logs/arm-vm.jsonl').write_text(''.join(json.dumps(s)+'\n'for s in calls))
with P('logs/lifecycle.tsv').open('w')as f:
 print('time UTC','test','event','pid','all','arm',sep='\t',file=f)
 for s in calls:print(time.strftime('%FT%TZ',time.gmtime(s['time'])),s['run'],s['event'],s.get('pid',''),s['count'],len({p for p,_ in s['pids']}&pids),sep='\t',file=f)
print('Total ARM VMs',len(samples),'peak among ARM start/exit samples',peak,'whole host peak at these times',peakall)
print('All ARM VM pids gone, exit codes zero, disks no longer staged, backing files unchanged')
