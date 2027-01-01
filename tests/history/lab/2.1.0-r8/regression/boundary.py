if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,statistics,sys,collections,csv,hashlib
def read(p):return json.loads(p.read_text())
def records(name):
 p=d/(name+'.jsonl')
 return [json.loads(a)for a in p.read_text().splitlines()]if p.is_file()else []
def ms(x):return round(x/1e6,6)
summary=[];cnt=collections.Counter(); seen=set()
for group in ['contention','fwproof']:
 for p in sorted(P(group,'runs').glob('*/case.json')):
  c=read(p)
  if c['result']=='in-progress':continue
  d=p.parent/c['fw']/'evidence'
  rerun=group=='fwproof';serial=p.parent.name[-8:]
  if rerun and c['result']=='executed':assert c['verified'],serial
  completed=c['result']=='executed'
  cn=records('contention')
  for path in sorted(d.glob('*-measure.json')):
   tag=path.name[:-len('-measure.json')]
   if not path.stat().st_size:
    assert not completed
    print('No measurement',serial,tag)
    continue
   m=read(path);pid=m['pid'];times=[v for v in cn if v['target']==pid]
   lock=next(v['ns']for v in times if v['action']=='locked')
   unlock=next(v['ns']for v in times if v['action']=='unlocked')
   old=next(v for v in records('after') if v['trial']==tag)
   ex=m['exit_ns'];tr=path.with_name(tag+'-timeline.tsv')
   if tr.exists():ex=min(ex,int(tr.read_text().splitlines()[0].split()[6]))
   assert lock<m['kill_ns']<=ex and 0<ex and m['flush_ns']<unlock
   stopped=max(v['first_missing_tx']for v in m['paths'].values());forwarded=max(v['last_tx'] for v in m['paths'].values())
   assert stopped<unlock and all(v['sent']-v['last']>12 and v['end_tx']>m['flush_ns']+130000000 for v in m['paths'].values())
   obs=next((v for v in times if v['action']=='wait' and v['holding'] and v['trip']>old['old']),None)
   assert obs and obs['dead'][old['kind']] and old['trip']>old['old'],(serial,tag)
   first=last=None;post=old
   if rerun:
    first,last=[v for v in records('boundary') if v['target']==pid];post=next(v for v in records('postunlock')if v['target']==pid)
    assert lock<first['ns']<last['ns']<unlock<post['ns']
    assert first['trip']==old['trip'] and first['holding']
    assert 'br-lan' not in first['gate']+last['gate'] and all('service_ifaces' in v['gate'] for v in [first,last])
    assert old['kind']=='manager' or post['holding'] and 'br-lan' not in post['gate']
   h=hashlib.sha256(path.read_bytes()).hexdigest();assert h not in seen;seen.add(h)
   if not rerun or completed:cnt[(group,c['variant'])]+=1
   summary.append(dict(id=serial,attempt=('held-check' if completed else 'held-partial') if rerun else 'initial',result=c['result'],firmware=c['fw'],version=c['variant'],trial=tag,detected_hold=True,stop_ms=ms(stopped-ex),last_tx_ms=ms(forwarded-ex),withdraw_ms=ms(m['flush_ns']-ex),lock_remaining_ms=ms(unlock-ex),during_lock_checked=rerun,late_gate_closed=True if last else '',post_holding=post['holding'],post_closed='br-lan'not in post['gate'],source_sha256=h))
if summary:
 with open('report/lock-boundaries.tsv','w')as key:
  w=csv.DictWriter(key,fieldnames=summary[0],delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(summary)
for key,n in cnt.items():
 g,v=key
 sub=[r for r in summary if ('held-check' if g=='fwproof' else 'initial')==r['attempt'] and v==r['version']]
 print(g,v,n,'max',max(i['stop_ms'] for i in sub),'holding',sum(i['post_holding'] for i in sub),'closed',sum(i['post_closed'] for i in sub))
if '--final' in sys.argv:
 assert all(cnt[('fwproof',v)]==16 for v in ('2.1.0-r8','2.1.0-r1'))
