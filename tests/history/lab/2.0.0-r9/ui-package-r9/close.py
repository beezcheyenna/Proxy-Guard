if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import collections,csv,hashlib,datetime,os,json,shutil,re
now=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat()
root=P.cwd()
assert root.name=='2.0.0-r9'
events=[json.loads(s)for s in P('logs/vm.jsonl').read_text().splitlines()]
boot={e['pid']:e for e in events if e['event']=='boot'}
ex={e['pid']:e for e in events if e['event']=='exited'}
assert len(boot)==sum(e['event']=='boot'for e in events)
assert boot.keys()==ex.keys() and all(e['rc']==0 for e in ex.values())
roles=collections.Counter(); cases=collections.Counter();pids=set();initial=collections.Counter();nets=collections.Counter()
with open('checks/逐轮收尾.tsv','w',encoding='utf-8-sig')as t:
 w=csv.writer(t,delimiter='\t')
 w.writerow('组 场景 结果 角色 PID 进程名 网卡后端 初始版本 发行号 初始状态 保护状态 进程退出码 路径'.split())
 for p in sorted(list(P('runs').glob('*/case.json'))+list(P('arm/runs').glob('*/case.json'))):
  m=json.loads(p.read_text());cases[m['result']]+=1
  for role,vm in m.items():
   if not isinstance(vm,dict) or 'pid' not in vm:continue
   pid=vm['pid'];roles[role]+=1;pids.add(pid)
   assert vm['exit']==0 and pid in boot
   cmd=vm['command'];assert cmd[cmd.index('-nic')+1]=='none' and '-nodefaults' in cmd
   devices=[cmd[i+1]for i,x in enumerate(cmd)if x=='-netdev']
   assert all(x.startswith('stream,')and 'addr.type=unix' in x and str(root/'staging') in x for x in devices)
   net='unix'if devices else 'none';nets[net]+=1
   f=p.parent/role/'evidence/factory.json'
   obj=json.loads(f.read_text())if f.exists()else {}
   if role in ('arm24','arm25'): obj=json.loads((p.parent/role/'restarted.json').read_text())
   if role not in ('browser','peer') and m['result']=='executed':
    assert (obj.get('version'),obj.get('package_release'))==('2.0.0',8 if m['code'].startswith('bar8-') else 9),p
    assert obj['phase']=='disabled' and obj['enabled'] is False and obj['enforcement']=='off'
    if not role.startswith('arm'):initial[str((obj['phase'],obj['enforcement']))]+=1
   w.writerow([m['code'],m['scenario'],m['result'],role,pid,boot[pid]['name'],net,*[obj.get(k,'')for k in ('version','package_release','phase','enforcement')],ex[pid]['rc'],p])
assert pids==boot.keys()
left=[]
for p in P('/proc').glob('[0-9]*/comm'):
 try:
  if p.read_text().startswith('qemu-system') and str(root).encode()in(p.parent/'cmdline').read_bytes():left.append(p.parent.name)
 except (ProcessLookupError,FileNotFoundError,PermissionError):pass
active=[str(p)for p in P('staging').iterdir() if p.is_dir()or p.stat().st_size]
assert not left and not active
r=dict(utc=now(),root=str(root),cases=cases,boots=len(boot),roles=roles,network= nets,exits=len(ex),nonzero=0,peak_with_other_guests=max(e['count']for e in events),x86_router_initial=initial,active_QEMU=left,remaining_images_or_dirs=active,slot_locks=sorted(p.name for p in P('staging').iterdir()),free_gib=round(shutil.disk_usage(root).free/2**30,3))
assert r['peak_with_other_guests']<=8
assert not any(e['event'] in ('excess-abort','external-excess') for e in events)
print(r);P('checks/shutdown.json').write_text(json.dumps(r,indent=2))
