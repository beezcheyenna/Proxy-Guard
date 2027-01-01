"""Read timermore edge signals on independent monotonic and guest wall clocks."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import json, re, statistics, itertools
from pathlib import Path
here=Path(__file__).resolve().parent
assert str(here)==(_lab_root + '/projects/2.0.0-r6/extras/schedule')
base=here.parent.parent
def inspect(batch,j):
 logs=base/'records'/batch
 code=batch+'/%03d'%j
 source=next(logs.glob('%03d-*.log'%j),None)
 if source is None:return
 match=re.search(r'(\d{4}-\d{6}-[a-z]{2}\d{2}-\w+-schedule4-[0-9a-f]{8})',source.read_text())
 if not match:return
 folder=match[1]
 meta=json.loads((base/'runs'/folder/'case.json').read_text())
 if meta['result']=='in-progress':return
 if meta['result']!='executed':return dict(case=folder,result=meta['result'])
 d=base/'runs'/folder/folder.split('-')[2]/'evidence'
 def read(name):
  if name=='timing'and not (d/'timing.jsonl').exists():return []  # sparse event log only on sampler gaps > 450 ms
  return [json.loads(x) for x in (d/(name+'.jsonl')).read_text().splitlines() if x.endswith('}')]
 marks=read('milestones')
 end=next(z['end'] for z in marks if z['step']=='scheduled:plan')
 tx=read('schedule-send');ping=read('ping')
 wall=[z['wall']-z['start'] for z in tx+ping];bias=statistics.median(wall)
 def t(when):return round(when-(end-bias),6)
 def near(name,lo=-3,hi=12):
  return [z for z in read(name)if lo<=t(z['t'])<=hi]
 ar=read('arrivals');rx={z['tag']:z for z in ar}
 echo={z['tag']:z for z in read('schedule-echo')}
 result={'case':folder,'args':meta['args'],'end_epoch':end,'monotonic_at_end':end-bias,'seconds_reference':'UTC+08:00 06:00:50',
  'window_receipts':[z['tag']for z in ar if -52<=t(z['t'])<0],
  'paired_range_s':round(max(wall)-min(wall),7),
  'milestones_offset_from_median':[[z.get('label',z['step']),round(z['wall']-z['t']-bias,6)]for z in marks if 'wall'in z],
  'sampling_gaps':[[t(r['t']),round(r['gap'],6)]for r in near('timing',-15,15)],
  'nft_text_observation_ends':t(read('nft-event')[-1]['t']),
  'config_unique_sha_counts':{k:len(set(r['sha']for r in read('config-sample')if r['kind']==k))for k in ['client','rules']},
  'lost_gateway_pings':[p['target']for p in ping if -52<=t(p['start'])<15 and p['target'].startswith('gateway')and not p.get('ok')],
  'edge_segments':{},'crossing_tcp':[],'kernel':[],'states':[]}
 for v in '46':
  packets=[z for z in tx if z['version']==v and z['wall']>=end]
  segments=[]
  for yes,group in itertools.groupby(packets,lambda r:r['tag'] in rx):
   z=list(group)
   segments.append(dict(received=yes,n=len(z),first_send_s=t(z[0]['start']),last_send_s=t(z[-1]['start']),
      echoes=sum(r['tag']in echo for r in z),first_arrival_s=t(rx[z[0]['tag']]['t']) if yes else None))
  result['edge_segments'][v]=segments
  if batch=='timermore':
   assert [z['received']for z in segments]==[True,False,True]
   assert all(z['echoes']==(z['n'] if z['received']else 0)for z in segments)
   assert segments[1]['n']==[46,105][j]
  assert segments
  packets_in=[z for z in tx if z['version']==v and end-52<=z['wall']<end]
  result['edge_window_receipts_'+v]=[r['tag']for r in packets_in if r['tag']in rx]
  edge=[z for z in tx if z['version']==v and -2<=t(z['start'])<=12]
  result['max_edge_gap_around_end_'+v]=round(max((y['start']-x['start']for x,y in zip(edge,edge[1:])if y['wall']<end+4),default=0),6)
 for g in read('sent'):
  for r in g['probes']:
   if -52<=t(r['t0'])<0 and r['tag']in rx:
    if batch=='timermore':assert r['proto']=='tcp' and t(r['connected'])>0
    result['crossing_tcp'].append(dict(tag=r['tag'],connect_start=t(r['t0']),connect_return=t(r['connected']) if 'connected'in r else None,receipt=t(rx[r['tag']]['t']),echo_time=t(r['t1']),source=rx[r['tag']]['source']))
 if batch=='timermore':assert len(result['crossing_tcp'])==[2,0][j] and not result['window_receipts']
 for r in near('kernel',-1,11):
  counts={}
  for x in r['drops']:
   m=re.search(r'packets (\d+).*?proxy-guard:([\w_]+)',x)
   if m:counts[('in_'if x.startswith('iif')else 'out_'if x.startswith('oif')else '')+m[2]]=int(m[1])
  result['kernel'].append([t(r['t']),[k for k,v in r['ifaces'].items() if not v],counts])
 for r in near('file-events',-2,10):
  if r['name']!='status.json':continue
  z=r['value'];lw=z.get('lease_write')or{}
  result['states'].append([t(r['t']),z.get('phase'),z.get('reason'),z.get('passwall_path_pending',False),lw.get('result'),lw.get('lock_wait_ms'),lw.get('expires_uptime')])
 result['passwall_events']=[[t(r['t']),r['name'],r['op']]for r in near('events')if r['table']=='passwall']
 result['path']=[[t(r['t']),r['match'],r['requested'],r['busy']] for r in near('path-audit')]
 result['heartbeat']=[[t(r['t']),r['status']] for r in near('https') if r['host']=='hb.pghb.app']
 result['exit_check']=[[t(r['t']),(r['value'].get('exit_check')or{}).get('outcome')]for r in near('status',-5,14)]
 result['pages']=[[t(r['start']),t(r['t']),r.get('code',r.get('err'))]for r in near('visits')]
 return result
if __name__=='__main__':
 for batch in __import__('sys').argv[1:]:
  plan=base/'records'/batch/'plan.json'
  if not plan.is_file():continue
  tasks=json.loads(plan.read_text())
  data={}
  for j,task in enumerate(tasks):
   code=batch+'/%03d'%j
   r=inspect(batch,j)
   if not r:print(code,'pending');continue
   data[code]=r
   if 'edge_segments'not in r:print(code,'incomplete');continue
   print(code, 'window receipts',len(r['window_receipts']), 'TCP overlap',len(r['crossing_tcp']), 'post UDP segments in seconds after window')
   for v,lst in r['edge_segments'].items():
    print(' v'+v,[(z['received'],z['n'],z['first_send_s'],z['last_send_s'])for z in lst])
  if len(data)!=len(tasks):continue
  dest=here/(batch+'-boundary.json')
  if dest.exists():
   assert json.loads(dest.read_text())==data
  else:
   with dest.open('x')as out:json.dump(data,out,indent=1,ensure_ascii=False)

