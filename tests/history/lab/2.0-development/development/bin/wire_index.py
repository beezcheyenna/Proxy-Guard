if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from traffic_trace import trial
from trace_socks import audit
import os,csv,hashlib,json,collections,re
o=P(os.environ['out']);w=P(os.environ['W']);dest=o/'results';assert o.parent.parent==w and w==P.cwd()
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def table(n,rows):
 if not rows:return
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='')as f:
  t=csv.DictWriter(f,list(rows[0]));t.writeheader();t.writerows(rows)
cold=[];pressure=[];tracked=[]
for job in csv.DictReader((dest/'cases.csv').open(encoding='utf-8-sig')):
 d=o/'runs'/job['run'];e=d/'evidence'
 if job['test']=='cold_boot' and job['passed']=='True':
  pre=e/'preboot/complete.json';post=e/'postboot/complete.json';v=read(post);m=read(d/'manifest.json')
  assert read(pre)['ok']and v['ok'] and v['no_manual_service_refresh'] and job['prior_run']==m['prior']
  assert read(o/'runs'/m['prior']/'manifest.json')['ok']
  signals=[json.loads(l)for l in v['cold']['events'].splitlines()]
  guard=next(k['uptime']for k in signals if k['guard_table'])
  lan=next(k['uptime']for k in signals if k['lan_addresses']and any(a.get('scope')=='global' and a.get('family')in ['inet','inet6'] for item in json.loads(k['lan_addresses'])for a in item.get('addr_info',[])))
  after=v['states'][-1]
  assert after['phase']=='normal'and after['enforcement']=='allowing'and after['stable']>=60 and guard<lan
  probes=v['cold']['pump'];assert set(probes)=={'tcp4','udp4','tcp6','udp6'}and all(x['attempts']>100 for x in probes.values())and not sum(x['responses']for x in probes.values())
  assert not sum(v['cold']['arrivals'].values())and all(v['recovered_paths'].values())and len(v['recovered_paths'])==4
  cold.append(dict(job=job['job'],firmware=job['firmware'],mode=m['mode'],client=m['combo'],guard_uptime=guard,LAN_uptime=lan,attempts=sum(t['attempts']for t in probes.values()),arrivals=0,replies=0,management_access=True,router_traffic=True,automatic_recovery=True,paths_restored=4,stable_seconds=after['stable'],checks=len(v['checks']),first_run=m['prior'],run=d.name,before_sha256=sha(pre),after_sha256=sha(post)))
 if job['test']=='schedule_traffic':
  if not (e/'traffic-comparison.json').is_file():continue
  r=read(e/'traffic-comparison.json');m=read(d/'manifest.json');streams=r['streams']
  assert len(streams)==8 and {v['label']for v in streams}=={'4-tcp','4-udp','6-tcp','6-udp'}
  def lost(mode):return sum(s['failures']for s in streams if mode in (s['type'],s['label'][2:]))
  counter_before=r['before']['counters'];counter_after=r['after']['counters']
  assert counter_before==counter_after and r['nft_monitor']['interval_mentions']==0
  if not r['plugin_disabled']:assert counter_before and r['nft_monitor']['permit_mentions']>0 and r['before']['interval']==r['after']['interval']
  cap=(e/'limits.log')
  peaks=[max([int(k.split()[2])for k in cap.read_text().splitlines()if k.endswith(n)]or[0]) if cap.exists() else '' for n in ('remote','proxy')]
  transport=m.get('transport','socks')
  trace=trial(e)
  extension={'upstream':m.get('server','xray'),'transport':transport}
  if (e/'proxy.pcap').is_file() and transport=='socks':
   assert '0 packets dropped by kernel' in (e/'proxy-trace.log').read_text()
   extension.update(audit(e),proxy_sha256=sha(e/'proxy.pcap'))
  tracked.append({**extension,'job':job['job'],'trace':trace,'lan_sha256':sha(e/'lan-wire.pcap'),'peer_sha256':sha(e/'peer-wire.pcap')})
  pressure.append(dict(job=job['job'],run=d.name,client=m['combo'],upstream=m.get('server','xray'),transport=transport,enabled=not r['plugin_disabled'],pace_factor=r['traffic_pace_factor'],reply_deadline_s=r['reply_deadline_seconds'],total=sum(v['samples'] for v in streams),existing_failed=lost('existing'),new_failed=lost('new'),tcp_failed=lost('tcp'),udp_failed=lost('udp'),renewal_mentions=r['nft_monitor']['permit_mentions'],schedule_rewrites=0,guard_drops=0,backend_fd_peak=peaks[0],client_fd_peak=peaks[1],backend_limit_errors=(e/'backend.log').read_text(errors='replace').count('too many open files'),result=job['disposition'],reply_deadlines_met=sum(v['failures']for v in streams)==0,data_sha256=sha(e/'traffic-comparison.json')))
table('cold',cold);table('traffic',pressure)
(dest/'packet-traces.json').write_text(json.dumps(tracked,indent=1)+'\n')
print('cold',len(cold),'attempts',sum(r['attempts']for r in cold),'arrivals',sum(r['arrivals']for r in cold))
for row in pressure:print(*(row[k]for k in ['job','upstream','transport','enabled','pace_factor','total','existing_failed','tcp_failed','udp_failed','guard_drops','backend_limit_errors']))
