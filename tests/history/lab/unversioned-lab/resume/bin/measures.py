if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os,collections,sys
S=P(os.environ['B'])/'stability'
def j(f):return json.loads(f.read_text()) if f.is_file() else {}
def l(f):return [json.loads(x) for x in f.read_text().splitlines()if x.strip()] if f.is_file()else []
def count(items):return [sum(bool(x) for x in items),len(items)]
results={}
for mf in sorted(S.glob('*/manifest.json'),key=lambda p:p.parent.name[-23:]):
 m=j(mf)
 if m.get('phase')!='finished':continue
 e=mf.parent/'evidence';z=j(e/'summary.json');c=m['scenario'];d=dict(x.split('=',1)for x in m['flags'])['driver']
 r=results[m['id']]={'fw':m['fw'],'scenario':c,'driver':d,'finished':m.get('ok') and m.get('scenario_rc')==0 and m.get('powered_off') and m.get('stopped') and m.get('kvm',{}).get('enabled')}
 if not r['finished']:r.update(error=m.get('error',''));continue
 if d in ('route','route4'):
  v=j(e/'route.json');cycles=v['cycles']
  r.update(done=v['done'],cycles=len(cycles),direct=sum(x for y in cycles for k,x in y['delta'].items() if k.startswith('pgwan1_')),proxy=sum(x for y in cycles for k,x in y['delta'].items() if k.startswith('lo_')))
 if d=='endurance':
  v=j(e/'duration.json');a=l(e/'actions.jsonl');r.update(seconds=round(a[-1]['t']-a[-2]['t'],3),enforcement=v['final']['enforcement'],direct=v['counters']['pgwan1_udp4']+v['counters']['pgwan1_udp6'],proxy4=v['counters']['lo_udp4'],proxy6=v['counters']['lo_udp6'])
 if d.startswith('h03'):
  v=z['result'];q=v['checkpoints'];a=l(e/'samples.jsonl');hold=[x for x in a if x.get('hold')]
  r.update(held_samples=len(hold),early_recovered=sum(x.get('supervision',{}).get('last_restart_result')=='recovered'for x in hold),confirmed=v.get('accepted'),manual=v.get('manual'),final=q[-1]['enforcement'],final_reason=q[-1]['watch'].get('last_restart_result'),active_hold=bool(q[-1]['hold']),flows=q[-1].get('traffic'),selfheal=q[-1]['setup']['enabled'])
 if d=='h04cycle':
  v=z['result']; rounds=v['rounds'];wakes=l(mf.parent/'wake.jsonl')
  r.update(wakes=len(wakes),rounds=len(rounds),mode=v['final']['mode'],elapsed=[round(x['elapsed'],1) for x in rounds],flows=[sum(x['wire']) for x in rounds],final=v['final']['phase'],status=v['final']['policy'])
 elif d.startswith('h04'):
  v=z['result'];cap=j(e/'power.json');wakes=l(mf.parent/'wake.jsonl')
  r.update(kernel=cap['kernel'],memory_sleep=cap.get('state'),suspend_modes=cap.get('modes'),suspended=bool(v.get('suspended')),hardware_wake=bool(wakes))
  if wakes:
   obs=v['observations'];a=l(e/'clock.jsonl')[-1]
   r.update(qmp_suspend_seconds=round(wakes[0]['woken']-wakes[0]['t'],2),clock_gap=round(v['delta_boottime']-v['delta_monotonic'],2),observed_after_s=round(obs[-1]['t']-v['post']['monotonic'],1),status=obs[-1]['enforcement'],reason=obs[-1]['reason'],forwarding=count([u for x in obs for u in x['wire']]),socks=count([x['socks_code']=='204'for x in obs if 'socks_code'in x]),fast_lag=round(a['uptime']-a['fast'],2) if a.get('fast')else None)
 if d in ('dnsburst','dnscompare'):
  a=l(e/'samples.jsonl');rows=l(e/'owners.jsonl');r['fork_stable']=count([u['same']for u in rows])
  if d=='dnsburst':
   start=next((i for i,x in enumerate(a)if x['enforcement']=='allowing'),len(a))
   grps={'after':[x for x in a[start:]if x['label']!='restored'],'restored':[x for x in a if x['label']=='restored']}
  else:grps={k:[q for q in a if q['label']==k]for k in ['guard-off','guard-on']}
  for k,v in grps.items():
   if not v:continue
   r[k]=dict(n=len(v),status=dict(collections.Counter(x['enforcement']for x in v)),normal_strict=count([all(x['services'][p].get('dns')for p in ['normal','strict'])for x in v]),dns=count([t['ok'] for x in v for t in x['lan']['dns']]),router_dns=count([t['ok'] for x in v for t in x['router_dns']]),socks=count([x['socks']['http']=='204' for x in v]),echo=count([t['ok']for x in v for t in x['lan']['echo']]),drops=dict(collections.Counter(('6'if ':' in y['host']else'4')+y['proto']+('-bound' if y['bound'] else '-auto')for x in v for y in x['lan']['echo'] if not y['ok'])))
 if d.startswith('ops'):
  a={x['what']:x for x in l(e/'steps.jsonl')}
  if c.endswith('link'):
   b=a['repair-final'];r.update(install_rc=a['install']['rc'],repair_rc=a['repair']['rc'],final_links=len(b['links']),marker=b['marker'])
  else:
   b=a['saved'];r.update(remove_rc=a['remove']['rc'],retained=a['removed']['init'],aborted_marker=b['marker'],firewall_left=b['table'],preserved=bool(a['live']['confirmed']and a['live']['confirmed']==a['removed']['confirmed']),removed_links=len(a['removed']['links']),old_logs=len(a['removed']['history']),final_marker=a['final']['marker'],final_links=len(a['final']['links']),final_running=len(a['final']['running']))
 if d=='delayed':
  v=j(e/'roll.json');r['fresh']=count([bool(x['marker'] and x['accepted']['hold'] and x['accepted']['pending'] and x['after'] and x['final']['start']>x['accepted']['start'])for x in v['rounds']])
 if any(t in m['id'] for t in sys.argv[1:]):print(m['id'].split('-2026')[0],{k:v for k,v in r.items()if k not in ['fw','scenario','driver','finished']})
P('artifacts/special.json').write_text(json.dumps(results,indent=1,ensure_ascii=False))
