#!/usr/bin/env python3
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
import collections as col,statistics as S,json,os,csv
lab=P.cwd(); art=P(os.environ['art']); rep=art/'summary'
assert lab==P((_lab_root + '/projects/proxy-guard-lab/arm'))
def rec(p):return json.loads(p.read_text())
def save(p,v):
 temp=p.with_suffix(p.suffix+'.new')
 temp.write_text(json.dumps(v,indent=2,sort_keys=True,ensure_ascii=False,allow_nan=False)+'\n')
 temp.replace(p)
def stats(x):
 v=[q for q in x if isinstance(q,(int,float))]
 if not v:return None
 return dict(n=len(v),median=round(S.median(v),3),lo=min(v),hi=max(v))
allcases=col.defaultdict(list); fail=[]; quality={};details={}; proof=[]
for p in sorted(rep.glob('case-*/result.json')):
 x=rec(p)
 s=x['summary'];n=s['id'];m=x['profile'];q=x['quality']
 proof.append(dict(case=n,summary=str(p.relative_to(art)),timing=str((p.parent/'timeline.csv').relative_to(art)),raw=str(P(n)/'guest'),checks=str(P(n)/'guest'/'checked-final'),config_hash=m['guard_config'],client_hash=m['pw_config'],native_rule_hashes=m['hashes']))
 group=(s['guard'],s['pw'],s['scale'],s['mode'],s['cpus'],m['period'],m['guard_config'],m['pw_config'])
 allcases[group].append(s)
 notes=[]
 if not (q['observer'] and q['immutable'] and q['guest_powerdown'] and q['nic_none'] and q['verified']):notes.append("环境或采样质量需要复核")
 if q['wall_jitter_s']>.5:notes.append("墙上时钟有跳变")
 if not s['actual_both']:notes.append("未见双栈实际业务成功")
 if s['direct_packets']!=0:notes.append("检测到直连目的端流量或缺少计数器")
 if s['gap_tls_ok']>0:notes.append("探测前有实际 TLS 成功，请复核")
 if s['socks_gap_n'] and s['socks_gap_ok']<s['socks_gap_n']:notes.append("就绪后到探测前对照 SOCKS 曾失败")
 if not (s['pw_ready'] and s['peer'] and s['worker_started'] and s['healthy'] and s['allow']):notes.append("时序关键点缺失")
 if s['mode']=='healthy' and s['probe_failures']:notes.append("正常场景探测曾失败")
 if any(j['status_error'] or j['logs_error'] or not j['status_valid'] or not j['log_valid'] for j in x['snapshots'].values()):notes.append("状态或日志接口返回异常")
 for snapshot,values in x['snapshots'].items():
  if len(values.get('peer',{}))!=8:notes.append(snapshot+" 对端计数器不齐")
 if notes:fail.append(n)
 quality[n]=notes
 details[n]=dict(arm=q,after=x['traffic']['after_recovery_5s'],extras=x['extras'],temporary=x['snapshots'].get('delayed'),fast_boot=x['fast_boot'])
result=[]
for (guard,pw,scale,mode,cpus,period,config,client),ss in allcases.items():
 a=dict(guard=guard,pw=pw,scale=scale,mode=mode,cpus=cpus,period=period,guard_config=config,pw_config=client,count=len(ss),cases=[s['id'] for s in ss])
 for k in 'pw_ready socks gap_running gap_started gap_peer gap_ready_to_first_attempt gap_ready_to_first_peer gap_ready_to_policy gap_policy_to_first_peer gap_fast_to_dual gap_latest_native_chn_to_change gap_result gap_policy gap_allow gap_tls native_chn_elements post_ready_changes post_ready_scope post_ready_requests post_ready_jobs jobs_overlapped reported_audit_sec last_change_to_policy policy_to_worker guest_busy_pct host_busy_pct qemu_cores'.split():a[k]=stats([j[k] for j in ss])
 for k in 'socks_gap_ok socks_gap_n gap_tls_ok gap_tls_n direct_packets'.split():a[k]=sum(s[k] for s in ss if s[k]!=None)
 result.append(a)
save(rep/'groups.json',result)
save(rep/'review.json',quality)
save(rep/'evidence.json',proof)
save(rep/'details.json',details)
print(len(proof),'analyzed',len(result),'groups',len(fail),'require review')
for n in fail:print(n,quality[n])

