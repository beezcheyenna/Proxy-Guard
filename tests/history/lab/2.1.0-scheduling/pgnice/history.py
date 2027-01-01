if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,json,csv,hashlib
from pathlib import Path as P
from collections import Counter
v=P(os.environ['V']);t=P(os.environ['T'])
d=next(v.glob('raw/comparison/runs/*c3195e4c/ow24/evidence'))
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
fp=d/'05-core-measure.json'
m=json.loads(fp.read_text());start=m['kill_ns']
def msec(x):return round((int(x)-start)/1e6,6)
def read(path):return list(csv.DictReader(path.open(),delimiter='\t'))
lines=(d/'05-core-timeline.tsv').read_text().splitlines()
assert m['pid']==15903
q=next(x for x in read(t/'report/samples.tsv')if x['id']=='c3195e4c'and x['trial']=='05-core')
assert q['sha256']==sha(fp)
a=[l.split()for l in lines[2:]]
slot=[l for l in a if l[2]=='16147'and l[3]=='D'and l[8]=='44'and msec(l[0])>0]
assert len(slot)==23 and len(set(tuple(r[5:9])for r in slot))==1
hold=round((int(slot[-1][0])-int(slot[0][1]))/1e6,6);assert hold==55.532696
assert msec(max(x['last_tx']for x in m['paths'].values()))==float(q['lo']) and msec(max(x['first_missing_tx']for x in m['paths'].values()))==float(q['hi'])
near=min((q for q in map(json.loads,(d/'https.jsonl').read_text().splitlines())if q['host']=='hb.pghb.app'),key=lambda r:abs(start-r['t']*1e9))
record=dict(id=q['id'],trial=q['trial'],signal_ms=q['signal'],last_tx=q['lo'],first_loss=q['hi'],pidfd=q['pidfd'],watcher=lines[0].split()[2],tid=slot[0][2],syscall=44,D_samples=len(slot),D_ms=hold,D_first=msec(slot[0][0]),D_last=msec(slot[-1][0]),heartbeat_ms=msec(near['t']*1e9),status=near['status'],result_sha=sha(fp),timeline_sha=sha(d/'05-core-timeline.tsv'))
print(record)
P('report/historical.json').write_text(json.dumps(record,indent=1)+'\n')
out=P('report/historical-states.tsv')
out.write_text(lines[1]+'\n'+'\n'.join(' '.join(q)for q in a if -16000000<=int(q[0])-start<=110000000)+'\n')

