if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,struct,json,collections,sys
from statistics import median
out=P('analysis')
for label in sys.argv[1:]:
 data=json.load(open('extras/schedule/'+label+'-boundary.json'))
 report=[]
 for item,z in data.items():
  d=next((P('runs')/z['case']).glob('*/evidence'))
  def read(name):
   for line in (d/(name+'.jsonl')).open():yield json.loads(line)
  end=z['end_epoch'];begin=end-52;offset=end-z['monotonic_at_end']
  tx={r['tag']:r for r in read('schedule-send')}
  arrivals={r['tag']:r for r in read('arrivals')}
  echo=set(r['tag']for r in read('schedule-echo'))
  frames={}
  for dev in ('lqa','wqa'):
   frames[dev]=collections.defaultdict(list)
   with (d/(dev+'.pcap')).open('rb')as f:
    f.read(24)
    while b:=f.read(16):
     sec,us,n,count=struct.unpack('<IIII',b);frame=f.read(n)
     at=frame.find(b'QA2-sclock-')
     if at<0:continue
     tag=frame[at:].decode('ascii','ignore').rstrip('\x00')
     if tag in tx:frames[dev][tag].append(sec+us/1000000)
  def stamp(t):return None if t is None else round((t-begin)*1000,4)
  def observed(dev,tag):return frames[dev].get(tag,[None])[0]
  summary={'run':z['case'],'batch':item,'observer':'UTC+08:00','clock_span_s':z['paired_range_s'],'first_post_ms':{},'segments':z['edge_segments'],'post':0,'post_missing':0,'within':0,'within_received':0,'prior_arrivals_after_start':[],'in_window':len(z['window_receipts']),'late_egress':[]}
  with (out/(z['case']+'-edges.csv')).open('w',encoding='utf-8-sig',newline='')as f:
   w=csv.writer(f);w.writerow(['tag','phase_by_send','send_ms','LAN_seen_ms','external_seen_ms','received_ms','echo','received','path'])
   for tag,t in tx.items():
    when=t['wall'];y=arrivals.get(tag)
    receipt=y['t']+offset if y else None
    group='pre' if when<begin else 'hold' if when<end else 'post'
    a,b=observed('lqa',tag),observed('wqa',tag)
    line=[tag,group,stamp(when),stamp(a),stamp(b),stamp(receipt),tag in echo,bool(y),y and y['source']]
    w.writerow(line)
    if group=='pre' and receipt and receipt>=begin and receipt<end:summary['prior_arrivals_after_start'].append(line)
    if group=='hold':
     summary['within']+=1
     if y:summary['within_received']+=1
    if b and begin<=b<end:summary['late_egress'].append(line)
    if group=='post':
     summary['post']+=1
     if not y:summary['post_missing']+=1
     if y:summary['first_post_ms'].setdefault(t['version'],round((when-end)*1000,3))
  marks={r['step']:r for r in read('milestones')}
  if 'timer:fault-end'in marks:
   a=marks['timer:fault-begin']['t'];b=marks['timer:fault-end']['t']
   summary['fault']={'start':a+offset-end,'end':b+offset-end,'http_503':sum(1 for h in read('https')if a<h['t']<b and h['status']==503 and h['host']=='hb.pghb.app'),'arrivals_post_until_fault_end':[k for k,t in arrivals.items()if end<=t['t']+offset and t['t']<b]}
  report.append(summary)
  print(item,{k:v for k,v in summary.items()if k in ['first_post_ms','post','post_missing','within','within_received','in_window','fault']},'late WAN',len(summary['late_egress']))
 (out/(label+'-edge-summary.json')).write_text(json.dumps(report,indent=1,ensure_ascii=False)+'\n')
