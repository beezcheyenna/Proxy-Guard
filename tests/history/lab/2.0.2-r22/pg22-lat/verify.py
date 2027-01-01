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

from pathlib import Path as P
import hashlib,csv,json,statistics,sys,re
from collections import Counter
R=P(__file__).resolve().parent
old=R.parent/'2.0.2-r22'
actual=P((_lab_root + '/sources/2.0.2/artifacts/r22'))
h=hashlib.sha256(next(actual.glob('*.ipk')).read_bytes()).hexdigest()
assert h=='5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c'
assert h==(actual/'SHA256SUMS').read_text().split()[0]
def get(p):return json.loads(p.read_text())
def rows(d,name):
 f=d/(name+'.jsonl')
 return [json.loads(s) for s in f.read_text().splitlines() if s.strip()] if f.is_file() else []
def write(name,rows):
 with (R/name).open('w')as out:
  w=csv.DictWriter(out,fieldnames=rows[0].keys(),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
metrics=[];runs=[]
def calc(src,d,t,j,c,role,is_trace=False,rev=''):
 m=get(t);e=m['exit_ns']
 assert m['kill_ns']<=m['signal_done_ns']<=m['exit_ns'] and m['kill_ns']<=m['last_live_ns']<=e and m['flush_ns']>0
 assert set(m['paths'])=={'tcp4','tcp6','udp4','udp6'}
 x=list(m['paths'].values())
 assert all(a['sent']-a['last']>12 and a['last']>=35 and a['end_tx']>m['flush_ns']+130000000 and a['end_tx']>a['first_missing_tx']>a['last_tx'] for a in x)
 dt=lambda b:round((b-e)/1e6,6)
 hi=lambda name:max(a[name] for a in x)
 last=hi('last_tx');stop=hi('first_missing_tx')
 rec=dict(group=src,case=d.name,order=j,fw=c['fw'],program='sslocal' if c['fw']=='is24' else 'sing-box',role=role,
          jobs=0,pid=m['pid'],sampled=int(is_trace),exit_to_stop_ms=dt(stop),exit_to_revoke_notice_ms=dt(m['flush_ns']),last_pass_tx_ms=dt(last),last_rx_ms=dt(hi('last_rx')),
          signal_to_observed_exit_ms=-dt(m['kill_ns']),signal_to_stop_ms=round((stop-m['kill_ns'])/1e6,6),
          exit_uncertainty_ms=-dt(m['last_live_ns']),max_gap_ms=round(m['maxgap_ns']/1e6,6),
          upper_window_ms=round((stop-m['last_live_ns'])/1e6,6),holes=sum(a['holes'] for a in x),event=rev,
          **{k+'_ms':dt(a['first_missing_tx']) for k,a in m['paths'].items()},file=str(t.relative_to(R.parent)))
 metrics.append(rec)
 return rec
for a in csv.DictReader((old/'checks/timings.tsv').open(),delimiter='\t'):
 if a['version'] not in ('r22','repeat') or a['case'] not in ('ss','tproxy'):continue
 t=old/a['file'];d=t.parent;c=get(d/'case.json');assert c['ipk']==h
 evt=next(z for z in rows(d,'after') if z['kind']==a['role'])
 rec=calc('prior-'+a['version'],d,t,0,c,a['role'],False,evt['lease'].get('source',''))
 assert abs(rec['exit_to_stop_ms']-float(a['block_ms']))<.00006
for meta in sorted((R/'proof/cases').glob('*/run.json')):
 c=get(meta);d=meta.parent
 assert c['ipk']==h and c['nic']=='isolated unix socket only'
 assert c['exited']==0 and c['boot']
 assert (d/'proxy_guard_observe.so.txt').read_text().split()[0]=='0fcfd370c5602544fb63196c46258ec673bd9a2ce9739836d00a560d7ae8305f'
 assert 'luci-app-proxy-guard - 2.0.2-22' in (d/'tested.txt').read_text()
 good=c.get('verified') and c['result']=='executed'
 watch=rows(d,'watch');after=rows(d,'after');counters=rows(d,'counters');pre=rows(d,'pretrial')
 runs.append({'name':d.name,'type':c['type'],'fw':c['fw'],'status':c['result'],'package':c['ipk'],'measurements':len(after),'valid':bool(good)})
 if not good:print('NOT a complete run:',d.name,len(after));continue
 assert len(after)==len(counters)==len(list(d.glob('*-measure.json')))==len(watch)
 if c['type'] in ['series','load','renew']:assert len(after)==len(pre)
 for i,a in enumerate(after):
  k=a['kind'];trial=a.get('trial',k);t=d/(trial+'-measure.json');m=get(t)
  assert k in ('core','manager') and m['pid'] in watch[i]['bindings'] and watch[i]['info']['error']==0
  assert (k=='core' and m['pid']==watch[i]['core']['pid']) or (k=='manager' and m['pid'] in watch[i]['managers'])
  assert a['rc']==0 and a['trip']>a['old'] and a['holding'] and a['last'][k] and 'br-lan' not in a['gate'] and 'service_ifaces' in a['gate']
  assert counters[i]['trial']==trial and any(re.search(r'packets [1-9]\d* .*drop.*proxy-guard:services',s) for s in counters[i]['lines'])
  evt=(a.get('lease') or {}).get('source','')
  rec=calc(c['type'],d,t,i//2+1,c,k,pre and pre[i]['trace'] or False,evt)
  if pre: assert pre[i]['trial']==trial and pre[i]['pid']==m['pid']
  if c['type']=='load':
   cpu=rows(d,'cpu')[i]
   assert cpu['trial']==trial and len(cpu['info'])==cpu['jobs']
   for info in cpu['info']:
    start,end,used,done=info.split()
    assert done=='True' and float(used)>0 and float(start)<m['kill_ns']/1e9<m['exit_ns']/1e9<float(end)
   rec['jobs']=cpu['jobs']
  if rec['sampled']:
   tracepath=t.parent/(trial+'-timeline.tsv')
   assert tracepath.is_file() and tracepath.stat().st_size>500
   assert next(x for x in rows(d,'tracer') if x['trial']==trial)['returncode']==0
write('timings.tsv',metrics)
if runs:write('runs.tsv',runs)
print('ipk',h)
print('runs',len(runs),'fully verified',sum(v['valid'] for v in runs))
for data in ['prior','current','client','series','load','renew','idle','busy','targeted']:
 selected=[v for v in metrics if (data=='prior' and v['group'].startswith('prior')) or (data=='current' and not v['group'].startswith('prior')) or (data in ['idle','busy'] and not v['group'].startswith('prior') and bool(v['jobs'])==(data=='busy')) or v['group']==data or (data=='targeted' and not v['group'].startswith('prior') and ((v['fw']=='is24')==(v['role']=='manager')))]
 if not selected:continue
 print(data,len(selected),'holes',sum(v['holes'] for v in selected),'events',Counter(v['event'] for v in selected))
 for grp in ['all','is24-manager','ow24-core','is24-core','ow24-manager']:
  vs=[v for v in selected if grp=='all' or v['fw']+'-'+v['role']==grp]
  if vs:
   xs=[v['exit_to_stop_ms']for v in vs]; print(grp,len(xs),'ms',round(min(xs),3),round(statistics.median(xs),3),round(max(xs),3),'max_signal',round(max(v['signal_to_stop_ms'] for v in vs),3),'max_uncert',round(max(v['exit_uncertainty_ms'] for v in vs),3),'over40',sum(a>=40 for a in xs))
