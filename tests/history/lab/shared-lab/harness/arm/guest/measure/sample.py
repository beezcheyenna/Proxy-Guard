if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,time,subprocess,threading,os,sys
from pathlib import Path as P
out=P('/mnt/pg-evidence')
run=P('/var/run/proxy-guard')
assert out.is_mount() and P('/.pg-arm-lab').exists()
def read(p):
 try:return p.read_text(errors='replace')
 except OSError:return ''
def obj(n):
 try:return json.loads(read(run/(n+'.json')))
 except ValueError:return {}
def pick(x,fields):return {k:x[k] for k in fields.split() if k in x}
def now():return round(time.monotonic(),4)
def write(f,x):
 x.update(t=now(),wall=round(time.time(),4))
 print(json.dumps(x,ensure_ascii=False,separators=(',',':')),file=f,flush=True)
def done():return (out/'stopped').exists()
def main():
 prev=None;marked=False
 with (out/'state.jsonl').open('w') as f,(out/'changes.log').open('w') as g:
  while not done():
   s=obj('status');fast=obj('fast')
   m=pick(s,'updated_uptime phase reason blocked successes failures last_probe_id last_probe last_probe_ok last_attempt_uptime probe_started probe_running probe_waiting probe_waiting_since passwall_path_pending passwall_path_error probes udp_probe exit_check heartbeat next_probe')
   w=pick(fast,'updated_uptime phase holding boot_pending all_up tcp udp dns cause notice trip wait_remaining probe_seen probe_after log_pending stale')
   pw=pick(obj('pw-decision'),'closed updated audit_seconds error')
   sup=pick(obj('supervision'),'state restart_count')
   write(f,dict(main=m,fast=w,pw=pw,sup=sup,pid=read(run/'daemon.pid').strip()))
   state=[m.get(k) for k in 'phase probe_waiting probe_running last_probe_id last_probe_ok successes passwall_path_pending'.split()]+[w.get(k) for k in 'phase holding all_up log_pending trip'.split()]
   if prev!=state:
    print(now(),*state,file=g,flush=True);prev=state
   if m.get('phase')=='healthy' and not m.get('blocked') and not w.get('holding') and not (out/'healthy').exists():
    (out/'healthy').touch()
   if m.get('last_probe_id') and m.get('last_probe_ok') is False:
    q=out/('fail.%d'%m['last_probe_id'])
    if not q.exists():q.touch()
   time.sleep(.3)
def kernel():
 with (out/'kernel.jsonl').open('w') as f:
  while not done():
   start=now()
   try:
    r=subprocess.run(['nft','-j','list','table','inet','proxy_guard'],capture_output=True,text=True,timeout=8)
    ss={};counts={}
    for z in json.loads(r.stdout or '{}').get('nftables',[]):
     a=z.get('set',{});b=z.get('rule',{})
     if a.get('name') in ('healthy_ifaces','service_ifaces'):ss[a['name']]='br-lan' in str(a.get('elem',[]))
     if 'proxy-guard:' in b.get('comment','') and any('drop' in i for i in b['expr']):
      k=b['chain']+':'+b['comment'].split(':')[-1]
      counts[k]=counts.get(k,0)+sum(i.get('counter',{}).get('packets',0) for i in b['expr'])
    write(f,dict(start=start,rc=r.returncode,sets=ss,counts=counts,allow=all(ss.get(k) for k in ('healthy_ifaces','service_ifaces'))))
   except Exception as e:write(f,dict(start=start,error=type(e).__name__))
   time.sleep(1)
def control():
 with (out/'socks.jsonl').open('w') as f:
  while not done():
   start=now()
   try:
    r=subprocess.run(['curl','-q','--noproxy','','--proxy','socks5h://127.0.0.1:1080','--cacert','/tmp/pg-offline-fixture/cert.pem','--connect-timeout','2','--max-time','4','-s','-o','/dev/null','-w','%{http_code}','https://two.test/health'],capture_output=True,text=True,timeout=8)
    write(f,dict(start=start,rc=r.returncode,http=r.stdout,ok=r.returncode==0 and r.stdout=='204'))
   except Exception as e:write(f,dict(start=start,error=type(e).__name__))
   time.sleep(4)
def passwall():
 last=''
 with (out/'passwall-events.log').open('w') as f:
  while not done():
   s=read(P('/tmp/log/passwall.log'))
   if s!=last:
    delta=s[len(last):] if s.startswith(last) else s
    for l in delta.splitlines():
     if any(k in l for k in ('运行完成','加载 nftables','删除 nftables','清空并关闭相关程序','监听端口','启动延时','重启','Started','started','completed')):
      print(now(),l,file=f,flush=True)
    last=s
   time.sleep(.3)
workers=[threading.Thread(target=m) for m in (main,kernel,control,passwall)]
for t in workers:t.start()
for t in workers:t.join()
