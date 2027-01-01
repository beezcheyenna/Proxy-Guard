"""Join independent pings with LAN, WAN, service status and multi-stage UI observations."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from network_report import *
def episodes(records,predicate,when='start'):
 periods=[];active=None
 for j in records:
  t=j[when]
  if predicate(j):
   if active is None:active={'from':round(t,3),'samples':0,'first_next_success':None};periods.append(active)
   active['samples']+=1;active['last']=round(t,3)
  elif active is not None:
   active['first_next_success']=round(t,3);active=None
 return periods
def resolution(x):
 st=evidence(x,'milestones')
 clock=lambda tag:next((e['t']for e in st if e['step']==tag),None)
 ps=evidence(x,'ping')
 allrows=evidence(x,'checks')
 full=clock('natural:start')
 a=full or clock('ping:start')
 b=clock('natural:end')or clock('ping:end')
 if not a or not b:return {}
 def between(name):
  return [r for r in evidence(x,name) if r.get('start',r['t'])>=a and r['t']<=b]
 q={'key':key(x),'run':x['run'],'window':[a,b],'seconds':round(b-a,2)}
 selected={p:sorted([v for v in ps if v.get('target')==p and a<=v['start'] and v['t']<=b],key=lambda z:z['start'])for p in ['wan4','wan6','gateway4','gateway6']}
 for p,s in selected.items():
  if not s:continue
  q[p]={'sample':len(s),'miss':sum(not v.get('ok')for v in s),'episodes':episodes(s,lambda e:not e.get('ok')),'rtt_ms':metrics([r['ms']for r in s if r.get('ms')is not None]),'max_gap':round(max((t['start']-h['start']for h,t in zip(s,s[1:])),default=0),3)}
 q['window_type']='traffic' if full else 'including-activation'
 q['assertions']=[(z['key'],z['seen'],z['t'])for z in allrows if '.verdict'in z['key']]
 tx=between('sent')
 rx={z['tag']for z in evidence(x,'arrivals')}
 def none_in(v):return all(p['tag']not in rx for p in v['probes'])
 q['groups']=len(tx)
 q['no_rx']=sum(none_in(g)for g in tx)
 q['no_echo']=sum(allmiss(g)for g in tx)
 q['no_rx_periods']=episodes(tx,none_in)
 q['visits']=dict(Counter(str(h.get('code')or h.get('err')) for h in between('visits')))
 q['steady_client_changes']=Counter(h.get('name')for h in between('events')if h['table']=='passwall'and h['op'] in [12,14])
 q['http']=dict(Counter((h.get('host')or'-')+' '+str(h.get('status')) for h in between('https') if h['host']in ('hb.pghb.app','one.test','two.test')))
 s=between('status')
 q['observed']=dict(Counter(str(t['value'].get('enforcement'))+' '+str(t['value'].get('reason'))for t in s))
 file_states=[z for z in between('file-events') if z['name']=='status.json']
 def waitfw(z):return '防火墙' in str(z['value'].get('reason',''))
 fw=[v for v in file_states if waitfw(v)]
 q['wait']=episodes(file_states,waitfw,'t')
 q['lease_outcomes']=Counter((h['value'].get('lease_write')or{}).get('result')or'-' for h in file_states)
 q['config_changed']=0
 configs={};markers=[];prev=None
 for item in evidence(x,'config-sample'):
  k=item['kind'];new=(item['sha'],item['stat'])
  if k in configs and configs[k]!=new and a<=item['t']<=b:q['config_changed']+=1
  configs[k]=new
 q['config_baseline']=sorted(configs)
 for r in evidence(x,'path-audit'):
  if a<=r['t']<=b and r['set']!=prev:markers.append(r['t'])
  prev=r['set']
 q['revisions']=len(markers)
 q['event_cap']=len(evidence(x,'events'))==44000
 q['raw_end_s']=round(evidence(x,'events')[-1]['t']-a,1) if q['event_cap'] else None
 q['pending_decision']=episodes(between('path-audit'),lambda s:not s['match'],'t')
 q['full_request']=episodes(between('path-audit'),lambda s:s['requested'],'t')
 q['busy']=episodes(between('path-audit'),lambda s:s['busy'],'t')
 q['drop_last']=next((r['drops'] for r in reversed(between('kernel'))if r['drops']),[])
 q['drop_first']=next((r['drops'] for r in between('kernel')),[])
 screen=browser(x)
 if screen:
  q['board']=dict(Counter(r['value'][0]for r in screen if r['id'].startswith('panel.')))
  q['ui_busy']=[r['id'] for r in screen if r['id'].startswith('visible.') and '防火墙正忙' in str(r['value'])]
  q['ui_wait']=[r['id'] for r in screen if r['id'].startswith('visible.') and '等待防火墙规则核验' in str(r['value'])]
  q['ui_fw']=[r['id']for r in screen if r['id'].startswith('visible.') and '防火墙' in str(r['value'])]
 if 'wan4'in q:
  for chunk in q['wan4']['episodes']:
   low,hi=chunk['from']-.85,chunk['last']+1.4
   chunk['wait_firewall']=sum(low-1.8<=z['t']<=hi for z in fw)
   chunk['path_transition']=sum(low-1.8<=z['t']<=hi and not z['match'] for z in between('path-audit'))
   chunk['v6_lost']=sum(low<=z['start']<=hi and not z['ok']for z in selected['wan6'])
   chunk['alerts']=list(dict.fromkeys(str(z['value'].get('reason'))for z in file_states if low-1.8<=z['t']<=hi))
   chunk['tcp_udp_no_arrivals']=sum(low<=z['start']<=hi and none_in(z) for z in tx)
 return q
def showstats(x):
 q=resolution(x)
 if not q:return
 print(key(x),x['fw'],x['args'],q['seconds'],'visits',q['visits'],'set',q['steady_client_changes'].most_common(3),'http',q['http'],'rxmiss',q['no_rx'],'pingmiss',[(k,q[k]['miss'],q[k]['sample'])for k in ['wan4','wan6','gateway4','gateway6']if k in q])
 print('overview',q['observed'],'fw-waits',len(q['wait']),'cache',len(q['pending_decision']),'full-check',len(q['busy']),'drops',str(q['drop_last'])[:142])
 if 'wan4'in q:print('ping episodes',str(q['wan4']['episodes'])[:650])
if __name__=='__main__':
 for x in sorted(collect(),key=key):
  if x['outcome']=='executed' and (x['group'].startswith('pw-')or 'ping'in x['args']) and (len(sys.argv)<2 or key(x)in sys.argv):showstats(x)
