if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,csv,json,statistics as st
R=P('checks')
bench=R/'clients'
read=lambda f:json.loads(f.read_text())
lines=lambda f:list(map(json.loads,f.read_text().splitlines()))
target=read(R/'result.json')['sha256']
hashes=read(R/'files.json')['luci-app-proxy-guard']['files']
base='d190568575c1dc82f57fdf671337061469fda1d06604d8b2347c1fc029fcb87f'
names={'pw':'PassWall','p2':'PassWall 2','oc':'OpenClash','nk':'Nikki','hp':'HomeProxy'}
rows=[];cases=set();monitor_ok=False
for f in sorted(bench.glob('*/case.json')):
 c=read(f);d=f.parent
 assert c['kit']['guest/bench']=='5c7bf533b663611d25f1c2be7412e8836d70df3254bc65d1c7946644a3063587'
 assert c['ipk'] in (base,target) and c['verified'] and c['result']=='executed' and c['vm']['exit']==0 and c['vm']['boot']
 curr=c['ipk']==target
 ver='r21' if curr else 'r20'
 test=c['scenario'].rsplit('-',1)[0]
 fw={'is24':'iStoreOS','ow24':'OpenWrt'}[c['fw']]
 client=names[c['client'][:2]]
 assert (ver,client,test,c['client']) not in cases
 cases.add((ver,client,test,c['client']))
 assert 'luci-app-proxy-guard - 2.0.2-'+ver[1:] in (d/'versions.txt').read_text()
 if curr:
  for mod in ('proxy_guard_observe.so','fast-watch.uc','fast-state.uc'):
   sha,name=(d/(mod+'.txt')).read_text().split()
   assert hashes[name.lstrip('/')]==sha
 log=(d/'assertions.log').read_text()
 watches=lines(d/'watch.jsonl')
 if test=='observe':
  assert curr and 'PASS monitor observes exit without firewall' in log and 'PASS service monitoring disabled' in log
  assert len(watches)==2 and all(w['core']['pid'] in w['bindings'] for w in watches)
  monitor_ok=True
  continue
 assert 'PASS forwarding and exit' in log
 if curr:assert 'PASS unrelated exit and DNS-only exclusion' in log
 if test=='standard': assert 'PASS revalidated under wait and stable policy' in log
 after=lines(d/'after.jsonl')
 ctr=lines(d/'counters.jsonl') if curr else []
 assert len(after)==len(watches)==len(list(d.glob('*-measure.json')))
 if curr:assert len(ctr)==len(after)
 if test=='repeat':assert len(set(w['core']['pid'] for w in watches))==4
 if len(watches)==2:
  assert watches[0]['core']==watches[1]['core'] and after[0]['kind']=='manager' and after[1]['kind']=='core'
 for i,(w,a) in enumerate(zip(watches,after)):
  kind=a['kind'];trial=kind+('-'+str(i) if test=='repeat' else '')
  m=read(d/(trial+'-measure.json'))
  assert a['rc']==0 and a['holding'] and a['trip']>a['old'] and 'br-lan' not in a['gate'] and 'service_ifaces' in a['gate']
  role=w['core']['exe'].split('/')[-1]
  if kind=='core':assert m['pid']==w['core']['pid']
  elif test=='jail':assert m['pid']==w['core']['ppid']
  else:assert m['pid'] in w['managers']
  if curr:
   assert m['pid'] in w['bindings'] and w['info']['error']==0 and a['last'][kind]
   assert a['lease']['revocation'] and a['lease']['result']=='revoked'
   assert ctr[i]['trial']==trial and any(re.search(r'packets [1-9]',s) for s in ctr[i]['lines'])
  assert set(m['paths'])=={'tcp4','tcp6','udp4','udp6'}
  paths=m['paths'].values()
  assert all(p['holes']==0 and p['last']>=35 and p['sent']-p['last']>12 and p['last_tx']<p['first_missing_tx'] and p['end_tx']>m['flush_ns']+130000000 for p in paths)
  t=m['exit_ns'];low=m['last_live_ns']
  assert 0<m['kill_ns']<=low<=t and m['flush_ns']>0
  last=max(p['last_rx'] for p in paths)
  miss=max(p['first_missing_tx'] for p in paths)
  ms=lambda n:round(n/1e6,6)
  rows.append(dict(version=ver,firmware=fw,client=client,core=role,trial=trial,scenario=test,exit_to_block_ms=ms(miss-t),exit_to_flush_notice_ms=ms(m['flush_ns']-t),exit_to_last_rx_ms=ms(last-t),exit_window_ms=ms(t-low),max_send_gap_ms=ms(m['maxgap_ns']),last_live_to_block_ms=ms(miss-low),signal_to_exit_ms=ms(t-m['kill_ns']),signal_to_block_ms=ms(miss-m['kill_ns']),service_drop_count_verified=curr,trip_before=a['old'],trip_after=a['trip'],case=d.name))
assert monitor_ok
out=R/'timings.tsv'
with out.open('w',newline='') as fd:
 wr=csv.DictWriter(fd,fieldnames=list(rows[0]),delimiter='\t')
 wr.writeheader();wr.writerows(rows)
summary={}
for group,keep in [('r20',lambda v:v['version']=='r20'),('r21',lambda v:v['version']=='r21'),('core',lambda v:v['version']=='r21' and v['trial'].startswith('core')),('manager',lambda v:v['version']=='r21' and v['trial']=='manager')]:
 vals=[r for r in rows if keep(r)]
 measures={'n':len(vals)}
 for key in rows[0]:
  if key.endswith('_ms'):
   deltas=[r[key] for r in vals]
   measures[key]=[round(f(deltas),4) for f in (min,st.median,max)]
 summary[group]=measures
 print(group,'n',len(vals),'min,median,max',measures['exit_to_block_ms'],'netlink',measures['exit_to_flush_notice_ms'],'last received',measures['exit_to_last_rx_ms'],'exit uncertainty up to',measures['exit_window_ms'][2])
(R/'timing.json').write_text(json.dumps(summary,indent=1)+'\n')
assert summary['r20']['n']==5
assert {r['core'] for r in rows if r['version']=='r21'}=={'xray','sing-box','mihomo','clash_meta','hysteria','sslocal','naive'}
assert {r['client'] for r in rows if r['version']=='r21'}==set(names.values())
assert summary['core']['n']==15 and summary['manager']['n']==11
assert len(cases)==19
std=next(bench.glob('*standard-candidate*'))
t=read(std/'manager-measure.json')['exit_ns']/1e9
rec=[r for r in lines(std/'wait.jsonl') if r['t']>t]
assert rec[0]['enforcement']=='blocked' and rec[-1]['enforcement']=='allowing'
assert any(r['phase']=='recovering' and r['enforcement']=='blocked' for r in rec)
assert rec[-1]['t']-t>15
print('PassWall standard recovery checked at',round(rec[-1]['t']-t,3))
assert all(r['exit_to_block_ms']>=0 for r in rows if r['version']=='r21')
print('PASS',len(cases),'cases,',len(rows),'exit tests and monitor / disabled mode')

