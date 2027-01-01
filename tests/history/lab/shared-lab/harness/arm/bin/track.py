#!/usr/bin/env python3
"""Finite, read-only queue observer. Never launches a VM. One atomic status file."""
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
import fcntl,subprocess as sp,datetime as dt,json,os,sys,time,re,traceback
cwd=P((_lab_root + '/projects/proxy-guard-lab/arm'))
assert P.cwd()==cwd and os.environ['lab']==str(cwd)
art=P(os.environ['art']);out=art/'summary';tmp=P(os.environ['tmp'])
assert len(sys.argv)==4
plan,log,pid=sys.argv[1:]
assert re.fullmatch('[a-z0-9-]+',plan)
assert re.fullmatch('[a-z0-9-]+-queue.log',log)
assert pid.isnumeric() and int(pid)>1
expect=_lab_os.environ['PG_LAB_VOLUME_UUID']
def guard():
 assert sp.check_output(['findmnt','-no','UUID','-T',_lab_root],text=True).strip()==expect
 assert str(cwd.resolve())==str(cwd) and out.resolve()==out and (out.stat().st_dev==cwd.stat().st_dev==P(_lab_root).stat().st_dev)
guard()
lock=(tmp/'tracking.lock').open('a')
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
def read(p):
 try:return p.read_text(errors='replace')
 except FileNotFoundError:return ''
def save(p,s):
 dest=p.with_suffix(p.suffix+'.new')
 dest.write_text(s)
 dest.replace(p)
def as_json(p,default):
 try:return json.loads(read(p))
 except ValueError:return default
def now():return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
def alive():
 try:return b'bin/queue\x00'+plan.encode()+b'\x00' in (P('/proc')/pid/'cmdline').read_bytes()
 except FileNotFoundError:return False
def published(n):
 q=out/n
 return all((q/f).is_file() for f in ('result.json','timeline.csv','hashes.json'))
def analyze(n):
 print(now(),'analyze',n,flush=True)
 guard()
 sp.run(['bin/analyze',n],check=True,timeout=120)
 guard()
 sp.run([sys.executable,'-B','bin/index.py',n],check=True,timeout=100)
def chart(summary):
 a=['# ARM64 隔离冷启动进度','','按每台来宾系统的启动时钟记录。下表的差值从 PassWall 原生日志显示运行完成起算，截止独立 HTTPS 对端首次实际收到 Guard 的 Web 请求。单位为秒。','','| 样本 | Guard | PassWall | 列表行 | 首个 Web 差值 | 核验通过差值 | 最后成功核验 | 集合代次变化 | SOCKS 期间 | 双栈 TLS 期间 | 目标直连包 |','| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
 for v in summary:
  val=lambda k:'—' if v.get(k) is None else str(v[k])
  lane=lambda k:val(k+'_ok')+'/'+val(k+'_n')
  a.append('| '+' | '.join([v['id'],v['guard'],v['pw'],str(sum(v[x] for x in ('lines4','lines6'))),val('gap_peer'),val('gap_policy'),val('reported_audit_sec'),val('post_ready_changes'),lane('socks_gap'),lane('gap_tls'),val('direct_packets')])+' |')
 a+=['','对照 SOCKS 和双栈 TLS 的分母仅统计就绪后至主程序第一次进入探测状态前完整起止的请求。目标直连计数仅含受控 TLS 或 UDP 测试端口。空缺值表示无对应测量或旧版不包含该核验机制。请结合各样本质量记录查看。','']
 save(out/'live.md','\n'.join(a))
def once():
 guard()
 names=[]
 for row in read(cwd/'conf'/(plan+'.plan')).splitlines():
  if row.startswith('#') or not row.strip():continue
  n=row.split()[0]
  assert re.fullmatch('case-[a-z0-9-]+',n)
  names.append(n)
 assert names and len(names)==len(set(names))
 logdata=read(art/log)
 running=alive()
 completed=[n for n in names if (art/n/'completed').exists()]
 errors=[]
 for n in completed:
  if not published(n):
   try:analyze(n)
   except Exception:traceback.print_exc();errors.append(n)
 summary=as_json(out/'summary.json',[])
 metrics={s['id']:s for s in summary}
 analyzed=[n for n in completed if published(n) and n in metrics and n not in errors]
 failed=re.findall(r'^failed (case-[a-z0-9-]+) ',logdata,re.M)
 queue_done=('queue-done '+plan) in logdata and len(completed)==len(names)
 started=re.findall(r'^start (case-[a-z0-9-]+) ',logdata,re.M)
 current=next((n for n in started if n not in completed and n not in failed),None)
 if not running and not queue_done and current:failed.append(current)
 if queue_done:state='done' if len(analyzed)==len(names) else 'analysis_error'
 elif failed:state='failed'
 elif not running:state='paused' if (cwd/'PAUSE').exists() else 'stopped'
 elif errors:state='analysis_error'
 else:state='running'
 statuses=[]
 for n in names:
  st='analyzed' if n in analyzed else 'completed' if n in completed else 'failed' if n in failed else 'running' if n==current else 'pending'
  one=dict(id=n,state=st,metrics=metrics.get(n))
  if n==current:
   one['qemu_start']=read(art/n/'start').strip() or None
   trace=read(art/n/'console.log')
   stamps=re.findall(r'ARM_CASE ([0-9.]+) [0-9]+ ([A-Z_]+[ a-zA-Z0-9_-]*)',trace)
   if stamps:one['stage']=stamps[-1][1].strip();one['stage_uptime']=float(stamps[-1][0])
   host=read(art/n/'host.csv').strip().splitlines()
   if len(host)>1:
    try:one['qemu_elapsed_s']=float(host[-1].split(',')[1])
    except (ValueError,IndexError):pass
  statuses.append(one)
 result=dict(updated_utc=now(),state=state,total=len(names),completed=len(completed),analyzed=len(analyzed),current=current,failed=sorted(set(failed)),analysis_errors=errors,queue_done=queue_done,queue_running=running,queue_log=log,plan=plan,cases=statuses)
 guard()
 chart([metrics[n] for n in names if n in analyzed])
 save(out/'progress.json',json.dumps(result,indent=2,sort_keys=True,ensure_ascii=False)+'\n')
 key=(state,current,len(completed),len(analyzed))
 return key
previous=None
while True:
 key=once()
 if key!=previous:print(now(),key,flush=True);previous=key
 if key[0] in ('done','failed','paused','stopped'):break
 if key[0]=='analysis_error' and not alive():break
 time.sleep(12 if key[0]=='running' else 45)

