#!/usr/bin/env python3
"""Summarize a powered-off ARM guest through passive records only."""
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

import csv,hashlib,json,statistics as st,collections as co,os,sys,re
from pathlib import Path as P
from decimal import Decimal
art=P(os.environ['art'])
assert art==P((_lab_root + '/artifacts/proxy-guard/arm'))
assert P.cwd()==P(os.environ['lab'])
out=art/'summary'
out.mkdir(exist_ok=True)
def txt(p):
 return p.read_text(errors='replace') if p.is_file() else ''
def raw(p,default={}):
 try:return json.loads(txt(p))
 except ValueError:return default
def lines(p):
 return [json.loads(s) for s in txt(p).splitlines() if s.strip()]
def rows(p):
 data=list(csv.DictReader(txt(p).splitlines()))
 for row in data:
  if 't'in row:row['t']=float(row['t'])
 return data
def save(p,x):
 s=json.dumps(x,sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)+'\n'
 if txt(p)!=s:
  temp=p.with_suffix(p.suffix+'.new')
  temp.write_text(s)
  temp.replace(p)
def savecsv(p,ds):
 if not ds:return
 fields=list(dict.fromkeys(k for row in ds for k in row))
 temp=p.with_suffix(p.suffix+'.new')
 with temp.open('w') as f:
  w=csv.DictWriter(f,fields);w.writeheader();w.writerows(ds)
 temp.replace(p)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def first(iterable,default=None):return next(iter(iterable),default)
def at(data,match=lambda x:True,col='t',begin=0,end=1e6):return first(row[col] for row in data if begin<=row[col]<end and match(row))
def r(value):return round(value,3) if value is not None else None
def diff(end,start):return r(end-start) if end is not None and start is not None else None
def med(values):return r(st.median(values)) if values else None
def count(data):return dict(co.Counter(data))
def water(ds,time,start,end):
 return [j for j in ds if (start or 0)<=j[time]<(end or 1e6)]
def cpu_summary(cpu,host,start,end):
 if start is None or end is None or start>=end:return {}
 m={}
 for tag,ds,col in [('guest',cpu,'t'),('host',host,'elapsed')]:
  vals=[j for j in ds if start<=float(j[col])<=end]
  if len(vals)<2:continue
  def delta(k):return int(vals[-1][k])-int(vals[0][k])
  elapsed=float(vals[-1][col])-float(vals[0][col])
  total=sum(delta(k) for k in 'user nice system idle iowait irq softirq steal'.split())
  if total<=0 or elapsed<=0:continue
  m[tag]={'samples':len(vals),'span_s':r(elapsed),'busy_pct':r(100*(1-(delta('idle')+delta('iowait'))/total)),'iowait_pct':r(100*delta('iowait')/total),'system_pct':r(100*(delta('system')+delta('irq')+delta('softirq'))/total)}
  if tag=='host':
   m[tag].update(qemu_cores=r((delta('quser')+delta('qsystem'))/float(vals[0]['clk'])/elapsed),min_free_MiB=int(min(int(j['free_kib']) for j in vals)/1024),max_load=max(float(j['load']) for j in vals))
  else:m[tag].update(min_free_MiB=int(min(int(j['avail_kib']) for j in vals)/1024),max_load=max(float(j['load1']) for j in vals))
 return m
def peer_counters(p):
 return dict((k,int(v)) for k,v in re.findall(r'counter (\w+) \{\s+packets (\d+) bytes',txt(p)))
def egress(data,start,end,strict=True):
 if start is None or end is None:return None
 obj={}
 for fam,proto in sorted(set((j['family'],j['proto']) for j in data)):
  lane=[j for j in data if j['family']==fam and j['proto']==proto and start<=j['start']<end and (not strict or j['end']<=end)]
  ok=[j for j in lane if j['ok']]
  obj[proto+str(fam)]={'tries':len(lane),'ok':len(ok),'first_try':r(at(lane,col='start')),'last_return':r(max((j['end'] for j in lane),default=None)),'first_ok_start':r(at(ok,col='start')),'first_ok':r(at(ok,col='end')),'last_failure':r(max((j['end'] for j in lane if not j['ok']),default=None)),'errors':count(j.get('error','validation') for j in lane if not j['ok'])}
 return obj
def intent(probes):
 def pick(a):
  return {k:a.get(k) for k in 'ok curl_code http_code milliseconds outcome enabled checked_uptime round'.split() if a.get(k) is not None} if isinstance(a,dict) else None
 return dict(id=probes.get('last_probe_id'),ok=probes.get('last_probe_ok'),failures=probes.get('failures'),successes=probes.get('successes'),phase=probes.get('phase'),probe_started=probes.get('probe_started'),web=[pick(a) for a in (probes.get('probes') or [])],udp=pick(probes.get('udp_probe')),ip=pick(probes.get('exit_check')),hb=pick(probes.get('heartbeat')))
def analyze(name):
 assert re.fullmatch('case-[a-z0-9-]+',name)
 d=art/name;g=d/'guest';sd=out/name
 assert (d/'completed').is_file()
 sd.mkdir(exist_ok=True)
 meta=raw(d/'meta.json')
 state=lines(g/'state.jsonl');traffic=lines(g/'traffic.jsonl');socks=lines(g/'socks.jsonl');kernel=lines(g/'kernel.jsonl')
 peer=sorted(lines(g/'peer-web.jsonl'),key=lambda q:q['t'])
 cp=rows(g/'cpu.csv');proc=rows(g/'proc.csv');host=rows(d/'host.csv');gen=rows(g/'generations.csv');native=rows(g/'native.csv')
 ready=[float(i.split()[0]) for i in txt(g/'passwall-events.log').splitlines() if '运行完成'in i or 'completed' in i.lower()]
 events=[(float(j[0]),j[1]) for j in re.findall(r'^ARM_CASE (\d+\.\d+) \d+ (.+?)$',txt(g/'progress.log'),re.M)]
 progress=dict((k,t) for t,k in events if 'OBSERVED' not in k)
 observed=[t for t,k in events if k=='OBSERVED healthy']
 base=progress.get('EXTRAS_BEGIN') or progress.get('SNAP late') or progress['COMPLETE']
 stop=progress['COMPLETE']
 wall=st.median(j['wall']-j['t'] for j in state)
 jitter=max(abs(j['wall']-j['t']-wall) for j in state)
 dt=max((b['t']-a['t'] for a,b in zip(state,state[1:])),default=None)
 health=lambda z:z['main'].get('phase')=='healthy' and not z['main'].get('blocked') and not z['fast'].get('holding')
 firstok=lambda s:s.get('last_probe_ok') is True
 up=lambda z:z['fast'].get('all_up') is True
 probe=lambda z:z['main'].get('probe_running') is True
 pending=lambda z:z['main'].get('passwall_path_pending') is True
 allowed=lambda z:z.get('allow') is True
 web=lambda z:z.get('name') in ('www.gstatic.com','connectivity-check.ubuntu.com')
 heartbeat=lambda z:z.get('name')=='hb.pghb.app'
 bootpeer=heartbeat if meta['mode'].startswith('public') else web
 later=lambda z:not z.get('delayed') and bootpeer(z)
 firstpolicy=lambda z:z['file']=='pw-decision.json' and z['closed']=='0' and z['error']=='0' and int(z['audit_seconds'])>=0
 t_ready=first(ready)
 t_probe=at(state,probe,end=base)
 t_web=at(peer,bootpeer,end=base)
 t_result=at(state,lambda z:bool(z['main'].get('last_probe_id')),end=base)
 t_pw=first((z for z in gen if firstpolicy(z) and z['t']<base),{})
 t_audit=t_pw.get('t')
 t_ok=at(state,health,end=base)
 t_kernel=at(kernel,allowed,end=base)
 t_fast=at(state,up,end=base)
 t_socks=at(socks,lambda z:z.get('ok'),end=base)
 called=first((z for z in state if z['main'].get('last_probe_id')),{}).get('main',{})
 probe_started=called.get('probe_started')
 phase=at(state,pending,end=base)
 gates=[z for z in state if pending(z) and z['t']<(t_probe or t_result or base)]
 wake=max([z['t'] for z in gates],default=None)
 t_snapshot={}
 snaps={}
 for a in sorted(g.iterdir()):
  if not a.is_dir() or not (a/'times').exists():continue
  times=dict((k,float(v)) for v,k in [i.split() for i in txt(a/'times').splitlines()])
  t_snapshot[a.name]=times
  s=raw(a/'status.json');log=raw(a/'logs.json');en=log.get('entries') or [];de=log.get('details') or []
  snaps[a.name]=dict(times=times,status_valid=bool(s),log_valid=bool(log),entries=len(en),types=count(e.get('event','?') for e in en),details=len(de),detail_types=count(e.get('event','?') for e in de),peer=peer_counters(a/'peer.nft'),skipped=log.get('skipped'),status_error=bool(txt(a/'status.err').strip()),logs_error=bool(txt(a/'logs.err').strip()))
 logs=raw(g/'late'/'logs.json')
 log_rows=[dict(t=r(z['time']-wall),level=z.get('level'),kind=z.get('event'),probe=(z.get('details') or {}).get('probe') if isinstance(z.get('details'),dict) else None) for z in logs.get('entries',[]) if 'time'in z]
 savecsv(sd/'events.csv',log_rows)
 fastrows=sorted(lines(g/'late'/'fast-events.jsonl'),key=lambda row:row.get('time',0))
 logged=[dict(t=r(j.get('time',0)-wall),event=j.get('event')) for j in fastrows]
 fast_times=[z['t'] for z in logged if z['event']=='fast_boot_ready']
 blocks=[z['t'] for z in logged if z['event']=='fast_blocked']
 webdetail=[];pid=None;seen=None
 for z in state:
  m=z['main']
  if not m.get('last_probe_id') or m.get('probe_running'):continue
  k=(m.get('last_probe_id'),m.get('probe_started'))
  if k==seen:continue
  seen=k;webdetail.append(dict(t=z['t'],fast=z['fast'].get('phase'),**intent(m)))
 save(sd/'probes.json',webdetail)
 relevant=[z for z in webdetail if z['t']<base]
 # The helper records distinct inotify identities. Reports missed short jobs as a lower bound.
 prior=t_ready or 0
 bound=t_audit or t_probe or t_web or t_result or base
 g4=lambda x:x['file']=='pw-set-change'
 def changes(file,start,stop):
  raw=[j for j in gen if j['file']==file and start<=j['t']<stop and j['action'] in ('close','replace') and int(j['bytes'])>0]
  seen=set();distinct=[]
  for j in raw:
   if j['hash'] not in seen:distinct.append(j);seen.add(j['hash'])
  return distinct
 def inspect(start,end):
  obj={}
  for k in ('pw-set-change','pw-scope-change','pw-full-request','pw-full-busy','pw-watch-ready','pw-decision.json'):
   js=changes(k,start,end)
   obj[k]={'distinct':len(js),'first':r(first((i['t'] for i in js))),'last':r(js[-1]['t']) if js else None}
  return obj
 gr=inspect(prior,bound)
 gb=inspect(0,bound)
 obj=[]
 for j in gen:
  if j['action']=='initial' and int(j['bytes'])<=0:continue
  obj.append({k:j[k] for k in 't file action bytes hash identity set scope updated audit_seconds closed error'.split()})
 savecsv(sd/'generations.csv',obj)
 events=[j for j in native if j['table']=='passwall' and j['t']<base]
 counts=co.defaultdict(list);sm=[]
 for j in events:
  if j['op'] in ('addelem','delelem'):counts[(j['object'],j['op'])].append(j)
 for (o,op),js in counts.items():sm.append(dict(object=o,op=op,records=len(js),elements=sum(int(z['elements']) for z in js),t_first=js[0]['t'],t_last=js[-1]['t']))
 savecsv(sd/'native.csv',sm)
 last_chn=max([z['t_last'] for z in sm if 'chn' in z['object'].lower()],default=None)
 chn_elems=sum(z['elements'] for z in sm if 'chn' in z['object'].lower())
 pids=co.defaultdict(list)
 for j in proc:pids[(j['role'],j['pid'],j['start'])].append(j)
 jobs=[];sampled=co.defaultdict(set)
 for (role,pid,t0),ls in pids.items():
  t=float(t0);end=ls[-1]['t']
  if not role.startswith(('audit','elements')):continue
  if end>=prior and t<bound:sampled[role].add(pid)
  if ls[0]['t']>base:continue
  # A change observed while a requested process exists is evidence of overlapping work.
  # It does not prove an exit code or whether the process had already read its ticket.
  renew=inspect(ls[0]['t'],end)
  jobs.append(dict(role=role,pid=int(pid),birth=t,first=r(ls[0]['t']),last=r(end),span=r(end-t),samples=len(ls),locked=sum(int(j['splitlock']) for j in ls),own_ticks=sum(int(ls[-1][k]) for k in ('user','system')),child_ticks=sum(int(ls[-1][k]) for k in ('childuser','childsystem')),set_changes=renew['pw-set-change']['distinct'],scope_changes=renew['pw-scope-change']['distinct'],requests=renew['pw-full-request']['distinct']))
 savecsv(sd/'jobs.csv',jobs)
 def sampled_cpu(start,end):
  ret=co.defaultdict(int)
  for (role,pid,t0),ls in pids.items():
   part=[z for z in ls if start<=z['t']<=end]
   if not part:continue
   ret[role]+=sum(int(part[-1][k])-(0 if float(t0)>=start else int(part[0][k])) for k in ('user','system'))
  return {k:r(v/100) for k,v in ret.items()}
 audits_before=[i for i in jobs if i['role']=='audit' and i['birth']<bound and i['last']>=prior]
 audit_overlap=[i for i in audits_before if any(i[k] for k in ('set_changes','scope_changes','requests'))]
 kernel_fail=sum(bool(i.get('error') or i.get('rc')) for i in kernel)
 t_warm=progress.get('WEB_RESTORED')
 boundary=snaps.get('late',{}).get('peer',{})
 full_window=egress(traffic,0,base)
 gaps=egress(traffic,t_ready,t_probe or t_result)
 early=egress(traffic,0,t_kernel)
 after=egress(traffic,(t_ok+5 if t_ok else None),base)
 delayed=egress(traffic,t_ready,t_warm)
 timeline=sorted([(t,k) for k,t in progress.items()]+[(t,'ready_native') for t in ready]+[(t,'fast_boot_ready') for t in fast_times]+[(t,'fast_blocked') for t in blocks]+[(t,k) for k,t in [('first_worker_running',t_probe),('first_peer',t_web),('first_result',t_result),('first_policy',t_audit),('first_healthy',t_ok),('first_healthy_and_service_ifaces',t_kernel),('first_socks',t_socks),('all_up',t_fast),('last_chn',last_chn),('last_pending',wake)] if t is not None])
 savecsv(sd/'timeline.csv',[dict(t=r(t),event=k) for t,k in timeline])
 swaps={}
 for k,v in progress.items():
  if k not in ('PW_STOP','GUARD_RESTART','PW_START','SENSITIVE_FAIL','NORMAL_FAIL','SENSITIVE_RESTORE','NORMAL_RESTORE','FW_RELOAD','SWITCH_A','SWITCH_B','WEB_RESTORED'):continue
  end=min([t for q,t in progress.items() if q in ('GUARD_RESTART','PW_START','NORMAL_FAIL','SENSITIVE_RESTORE','NORMAL_RESTORE','SWITCH_A') and t>v]+[stop])
  sub=[j for j in state if v<=j['t']<end]
  w=first((j['t'] for j in sub if j['fast'].get('holding') or j['main'].get('blocked')))
  down=at(kernel,lambda z:z.get('allow') is False,begin=v,end=end)
  tup=at(kernel,allowed,begin=down or v,end=end)
  subready=first(j for j in ready if v<=j<end)
  probes=[j for j in webdetail if v<=j['t']<end]
  t_policy=at(gen,firstpolicy,begin=subready or v,end=end)
  swaps[k]=dict(t=v,end=end,native_ready=subready,withdraw_state=w,withdraw_kernel=down,allow_kernel=tup,path_open=t_policy,first_new_running=at(state,probe,begin=subready or v,end=end),peer=at(peer,bootpeer,begin=subready or v,end=end),healthy=at(state,health,begin=max(w or v,subready or v,down or v),end=end),first_failed_result=at(probes,lambda j:not j['ok']),first_ok_result=at(probes,lambda j:j['ok'] is True),results=len(probes),failed=sum(j['ok'] is False for j in probes),traffic=egress(traffic,v,end),during_kernel_block=egress(traffic,down,tup or end),when_reopened=egress(traffic,tup+5 if tup else None,end),changes=inspect(subready or v,t_policy or end))
 sockwait=[j for j in socks if prior<=j['start'] and j['t']<=(t_probe or t_result or base)]
 tc=cpu_summary(cp,host,t_ready,t_probe or t_result)
 tg=cpu_summary(cp,host,t_ready,t_audit)
 scp=sampled_cpu(prior,bound)
 ok_dual=all(full_window.get('tls'+str(f),{}).get('ok',0) for f in (4,6))
 direct=sum(v for k,v in boundary.items() if k.startswith(('direct_https','direct_udp'))) if boundary else None
 t_dual=max((full_window['tls'+str(f)]['first_ok'] for f in (4,6)),default=None) if ok_dual else None
 latest=max([v['last'] for k,v in gb.items() if k in ('pw-set-change','pw-scope-change') and v['last'] is not None],default=None)
 health_info=dict(verified=(txt(g/'verified').strip()=='confirmed'),checked=txt(g/'checked').count(': OK'),immutable=digest(g/'checked')==digest(g/'checked-final') and digest(g/'config')==digest(g/'config-final'),observer='overflow=0 nlerrors=0' in txt(g/'observer.log'),kernel_fail=kernel_fail,watch_error=bool(txt(g/'watch.log')),client_error=bool(txt(g/'client.err')),wall_jitter_s=r(jitter),max_state_gap_s=r(dt),sampling_state=len(state),sampling_kernel=len(kernel),sampling_traffic=len(traffic),sampling_native=len(native),guest_powerdown=(d/'clean-poweroff').exists(),nic_none='-nic none' in txt(d/'command'))
 summary=dict(id=name,pw=meta['pw']['version'],guard=meta['guard']['version'],mode=meta['mode'],cpus=meta['cpus'],scale=meta['scale'],lines4=meta['sizes'][0],lines6=meta['sizes'][1],fast_block=first(blocks),pw_ready=r(t_ready),socks=r(t_socks),fast_all_up=r(t_fast),fast_boot_ready=first(fast_times),policy=r(t_audit),reported_audit_sec=int(t_pw['audit_seconds']) if t_pw else None,worker_running=r(t_probe),worker_started=probe_started,peer=r(t_web),result=r(t_result),healthy=r(t_ok),allow=r(t_kernel),tls_dual=r(t_dual),gap_running=diff(t_probe,t_ready),gap_started=diff(probe_started,t_ready),gap_peer=diff(t_web,t_ready),gap_result=diff(t_result,t_ready),gap_policy=diff(t_audit,t_ready),gap_allow=diff(t_kernel,t_ready),gap_tls=diff(t_dual,t_ready),native_last_chn=r(last_chn),native_chn_elements=chn_elems,last_change=latest,post_ready_changes=gr['pw-set-change']['distinct'],post_ready_scope=gr['pw-scope-change']['distinct'],post_ready_requests=gr['pw-full-request']['distinct'],post_ready_jobs=len(audits_before),jobs_overlapped=len(audit_overlap),last_change_to_policy=diff(t_audit,latest),policy_to_worker=diff(t_probe,t_audit),pending_last=r(wake),socks_gap_ok=sum(1 for j in sockwait if j.get('ok')),socks_gap_n=len(sockwait),gap_tls_ok=sum(j['ok'] for j in (gaps or {}).values()),gap_tls_n=sum(j['tries'] for j in (gaps or {}).values()),direct_packets=direct,guest_busy_pct=tc.get('guest',{}).get('busy_pct'),host_busy_pct=tc.get('host',{}).get('busy_pct'),qemu_cores=tc.get('host',{}).get('qemu_cores'),probe_failures=sum(j['ok'] is False for j in relevant),fast_boot_count=sum(t<base for t in fast_times),details_on_failure=snaps.get('delayed',{}).get('details'),details_late=snaps['late']['details'],observer_ok=health_info['observer'],actual_both=ok_dual,phase_pending=phase is not None)
 early_file=txt(g/'pg-early-times')
 early_seen=re.search(r'^seen ([0-9.]+)',early_file,re.M)
 start_value=txt(g/'start-uptime').strip()
 summary.update(first_table=float(early_seen[1]) if early_seen else None,service=float(start_value) if re.fullmatch('[0-9.]+',start_value) else None,traffic_started=progress.get('TRAFFIC_STARTED'),gap_ready_to_first_attempt=diff(probe_started,first(fast_times)),gap_ready_to_first_peer=diff(t_web,first(fast_times)),gap_all_up_to_first_peer=diff(t_web,t_fast),gap_socks_to_peer=diff(t_web,t_socks),gap_ready_to_policy=diff(t_audit,first(fast_times)),gap_policy_to_first_peer=diff(t_web,t_audit),gap_fast_to_dual=diff(t_dual,first(fast_times)),gap_policy_to_healthy=diff(t_ok,t_audit),gap_latest_native_chn_to_change=diff(latest,last_chn))
 report=dict(summary=summary,profile={k:meta[k] for k in 'guard_config pw_config native_delay driver period sampler kernel platform hashes'.split()},quality=health_info,observer=txt(g/'observer.log').strip().splitlines(),program_samples={k:len(v) for k,v in sampled.items()},control_seconds={'pw_to_policy':tg,'pw_to_worker':tc,'command_cpu_s_lower_bound':scp,'full':cpu_summary(cp,host,0,stop)},first_generation=t_pw,changed={'pw_to_policy':gr,'before_policy':gb},native=sm,snapshots=snaps,fast_boot=fast_times,fast_block=blocks,native_ready=ready,traffic={'baseline':full_window,'before_kernel_sample':early,'ready_to_first_worker':gaps,'ready_to_restore':delayed,'after_recovery_5s':after},progress=progress,extras=swaps,probe_total=len(webdetail),waiting_reasons=count(j['main'].get('probe_waiting') for j in gates if j['main'].get('probe_waiting')),last_native_before_worker=max((j['t'] for j in events if j['t']<(t_probe or t_result or base)),default=None),ready_times=observed)
 save(sd/'result.json',report)
 return summary
def run():
 names=sys.argv[1:] or [p.parent.name for p in sorted(art.glob('case-*/completed'))]
 for name in names:
  q=analyze(name);print(name,*(str(k)+'='+str(q[k]) for k in ('gap_running','gap_started','gap_peer','gap_policy','actual_both','direct_packets','observer_ok')),flush=True)
 all_cases=[raw(p)['summary'] for p in sorted(out.glob('case-*/result.json'))]
 savecsv(out/'summary.csv',all_cases)
 save(out/'summary.json',all_cases)
if __name__=='__main__':run()

