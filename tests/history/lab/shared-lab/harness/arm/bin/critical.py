#!/usr/bin/env python3
# Reconcile timestamped inotify token changes, nft counters and the supervising process.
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
import os,csv,json,collections as co,statistics as st
lab=P.cwd();art=P(os.environ['art']);out=art/'summary'
assert lab==P((_lab_root + '/projects/proxy-guard-lab/arm'))
def rd(p):
 return list(csv.DictReader(p.open())) if p.exists() else []
def save(p,x):
 temp=p.with_suffix(p.suffix+'.new')
 temp.write_text(json.dumps(x,indent=2,sort_keys=True,ensure_ascii=False)+'\n')
 temp.replace(p)
def r(x):return round(x,3) if x is not None else x
def at(x):return float(x['t'])
def lag(x,y):return r(x-y) if x is not None and y is not None else None
def uniq(js,key):
 return len(set(x[key] for x in js))
def summarize(js):
 return dict(first=r(at(js[0])),last=r(at(js[-1])),n=len(js)) if js else None
def ids_at(js,key):
 return sorted(set(j[key] for j in js))
def critical(p):
 report=json.loads(p.read_text());s=report['summary'];q=p.parent
 g=art/s['id']/'guest'
 proc=rd(g/'proc.csv');gen=rd(g/'generations.csv');native=rd(g/'native.csv');cpu=rd(g/'cpu.csv')
 start=s['pw_ready']; peer=s['peer']; end=s['policy'] or s['worker_running'] or peer
 if not (start and end):return
 phases={}
 for fam in ('4','6'):
  role='elements'+fam
  pname='passwall_chn'+('6' if fam=='6'else '')
  ops=[z for z in native if z['object']==pname and z['table']=='passwall' and z['op'] in ('addelem','delelem') and at(z)<end]
  workers=[z for z in proc if z['role']==role and at(z)<end]
  after=[z for z in workers if at(z)>max(start,at(ops[-1]) if ops else start)]
  phases[fam]=dict(events=summarize(ops),elements=sum(int(z['elements']) for z in ops),workers=summarize(workers),observed_pids=uniq(workers,'pid'),jobs_after_ready=uniq(after,'pid'),tail_s=lag(at(workers[-1]),at(ops[-1])) if workers and ops else None)
 epoch=[z for z in gen if start<=at(z)<=end+.001 and z['action'] in ('replace','close') and int(z['bytes'])>0]
 requests=[z for z in epoch if z['file']=='pw-full-request']
 relevant=[z for z in proc if start<=at(z)<=end and z['role']=='audit']
 noclosed=[z for z in epoch if z['file']=='pw-decision.json' and z['closed']=='1']
 touched=[z for z in native if z['table']=='passwall' and start<=at(z)<end]
 launches=[]
 reqids={}
 allreq=[z for z in gen if z['file']=='pw-full-request' and z['action'] in ('close','replace') and int(z['bytes'])>0 and at(z)<=end]
 resets=[z for z in gen if z['file'] in ('pw-set-change','pw-scope-change') and z['action'] in ('close','replace') and int(z['bytes'])>0 and at(z)<=end]
 for pid in sorted(set(int(z['pid']) for z in relevant)):
  js=[z for z in relevant if int(z['pid'])==pid]
  birth=float(js[0]['start'])
  requests_to_date=[z for z in allreq if at(z)<=birth]
  active=requests_to_date[-1] if requests_to_date else {}
  fresh={}
  for k,mark in (('set','pw-set-change'),('scope','pw-scope-change')):
   changes=[z for z in resets if z['file']==mark and at(z)<=birth]
   fresh[k]=changes[-1]['hash'] if changes else '0000000000000000'
  staleness=active and any(fresh[k]!=active.get(k) for k in fresh)
  renew=[z for z in allreq if at(js[0])<at(z)<at(js[-1])]
  invalidate=[z for z in resets if at(js[0])<at(z)<at(js[-1])]
  lock=[z for z in js if z['splitlock']=='1']
  a=active.get('hash')
  if a not in reqids:reqids[a]=len(reqids)+1
  launches.append(dict(pid=pid,request_ordinal=reqids[a],t_start=birth,t_end_sample=r(at(js[-1])),saw_split_lock=bool(lock),observed_duration_s=lag(at(js[-1]),birth),before_start_stale=bool(staleness),changes_during_job=len(invalidate),requests_during_job=len(renew),new_while_lock=sum(at(lock[0])<at(z)<at(lock[-1]) for z in resets) if lock else 0,child_ticks=int(js[-1]['childuser'])+int(js[-1]['childsystem'])))
 decision=report['first_generation']
 clock=report['control_seconds']['pw_to_policy']
 matched={k:decision.get(k)==allreq[-1].get(k) for k in ('set','scope','identity')} if decision and allreq else {}
 latest_change=max([at(j) for j in resets],default=None)
 latest_request=max([at(j) for j in allreq],default=None)
 sample=[z for z in cpu if start<=at(z)<=end]
 nominal=float(s['reported_audit_sec'] or 0)
 non_audit=lag(end,start+nominal) if decision else None
 all_window=[z for z in native if z['table']=='passwall' and at(z)<=end]
 changes=sum(bool(t['changes_during_job']) for t in launches)
 lock_changes=sum(bool(t['new_while_lock']) for t in launches)
 summary=dict(case=s['id'],ready_s=start,peer_s=peer,policy_s=s['policy'],ready_to_peer=s['gap_peer'],timeline_by_family=phases,after_ready_notifications=summarize(touched),after_ready_native_by_object=dict(co.Counter(z['object'] for z in touched)),after_ready_decisions_closed=len(noclosed),last_real_pw_event_s=r(at(all_window[-1])) if all_window else None,last_change_s=r(latest_change),last_full_request_s=r(latest_request),accepted_generation_matches_request=matched,after_ready_distinct_identities=uniq(requests,'identity'),after_ready_distinct_requested_set=uniq(requests,'set'),after_ready_distinct_requested_scope=uniq(requests,'scope'),after_ready_set_changes=s['post_ready_changes'],after_ready_scope_changes=s['post_ready_scope'],after_ready_full_requests=len(requests),first_ok_audit_seconds=s['reported_audit_sec'],before_successful_audit_approx_s=non_audit,last_change_to_policy_s=lag(s['policy'],latest_change),request_to_policy_s=lag(s['policy'],latest_request),policy_to_web_s=lag(peer,s['policy']),observed_audits=len(launches),apparently_stale_at_start=sum(i['before_start_stale'] for i in launches),observed_changing_during_job=changes,observed_changing_while_lock=lock_changes,cpu=clock,observed_jobs=launches)
 states=[json.loads(line) for line in (g/'state.jsonl').read_text().splitlines() if line.strip()]
 precise_start=next((float(i.split()[0]) for i in (g/'passwall-events.log').read_text().splitlines() if '运行完成' in i or 'completed' in i.lower()),start)
 precise_stop=next((u['t'] for u in states if u['main'].get('probe_running') is True),peer or end)
 window=[u for u in states if precise_start<=u['t']<precise_stop]
 gate=dict(samples=len(window),waiting_rule_verification=sum(u['main'].get('reason')=='等待防火墙规则核验' for u in window),pending_path=sum(u['main'].get('passwall_path_pending') is True for u in window),pending_log=sum(u['fast'].get('log_pending') is True for u in window),log_wait_label=sum(u['main'].get('probe_waiting')=='log_wait' for u in window),all_up=sum(u['fast'].get('all_up') is True for u in window),sensitive=sum(u['fast'].get('phase')=='sensitive' for u in window),sensitive_first=next((u['t'] for u in window if u['fast'].get('phase')=='sensitive'),None))
 summary['gate_samples']=gate
 restore=report['progress'].get('WEB_RESTORED')
 if restore:
  cycles=[]
  probes=json.loads((q/'probes.json').read_text())
  web_requests=[json.loads(t) for t in (g/'peer-web.jsonl').read_text().splitlines() if t.strip()]
  late=[t for t in web_requests if t.get('name')=='www.gstatic.com' and t.get('delayed')]
  for z in probes:
   if z['t']>=restore or z.get('ok') is not False:continue
   before=[u for u in states if u['main'].get('last_probe_id')==z['id'] and u['t']>=z['t']]
   entered=next((u for u in before if u['fast'].get('phase')=='delay'),None)
   sensitive=next((u for u in before if entered and u['t']>entered['t'] and u['fast'].get('phase')=='sensitive'),None)
   received=next((u['t'] for u in late if z['probe_started']<=u['t']<=z['t']),None)
   nextstart=next((u['probe_started'] for u in probes if u.get('id')==z['id']+1),None)
   e=entered['fast'] if entered else {}
   cycles.append(dict(id=z['id'],worker_s=z['probe_started'],first_peer_s=r(received),result_s=r(z['t']),outcomes=z['web'],delay_again_s=r(entered['t']) if entered else None,fast_notice=e.get('notice'),cause=e.get('cause'),service_up=e.get('all_up'),boot_pending=e.get('boot_pending'),trip=e.get('trip'),sensitive_again_s=r(sensitive['t']) if sensitive else None,hold_duration_sampled=lag(sensitive['t'],entered['t']) if entered and sensitive else None,next_probe_interval=lag(nextstart,z['probe_started'])))
  snap=report['snapshots'].get('delayed',{})
  recovery=report['extras'].get('WEB_RESTORED',{})
  delay=dict(mode=s['mode'],delayed_requests=len(late),cycles=cycles,native_ready_count=sum(t<restore for t in report['native_ready']),boot_ready_log_count=snap.get('types',{}).get('fast_boot_ready'),details=snap.get('details'),details_by_kind=snap.get('detail_types'),skipped=snap.get('skipped'),restored_s=restore,first_new_peer_after_restore_s=r(recovery.get('peer')),first_success_after_restore_s=r(recovery.get('first_ok_result')),restored_to_healthy_s=lag(s['healthy'],restore),restored_to_dual_tls_s=lag(s['tls_dual'],restore))
  summary['delay_test']=delay
  save(q/'delays.json',delay)
 save(q/'causality.json',summary)
 print(s['id'],'pw',start,'->',s['policy'],'->',peer,'postready',len(touched),'native events',s['post_ready_changes'],'set changes',len(requests),'requests',len(launches),'jobs',changes,'overlap',lock_changes,'during lock',matched)
for p in sorted(out.glob('case-*/result.json')):critical(p)

