[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -B - <<'PY'
from pathlib import Path as P
import json,hashlib,re
root=P('证据')
def rd(p):return p.read_text()
def js(p):return json.loads(rd(p))
def verify(test,note):
 if not test:raise RuntimeError(note)
 print('PASS',note)
def ids(p):return json.loads(p.read_text())
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
scripts=root/'scripts'
for hook in ('preinst','postinst','prerm','postrm'):
 verify(digest(scripts/('r5.'+hook))==digest(scripts/('r6.'+hook)),hook+' identical')
summary=js(root/'summary.json')
by_id={x['id']:x for x in summary}
expected={'is24-baseline':1,'ow24-baseline':1,'is24-syscall':1,'is24-diagnostic':1,'is24-registered2':0,'is24-setupoff2':2,'is24-offlive':1,'is24-guard':0,'is24-guardcheck':0,'is24-monitor':0,'is24-stoppedmonitor':1,'is24-tty':1}
for key,n in expected.items():
 row=by_id[key]
 p=root/key
 case=js(p/'case.json')
 verify(row['test']==row['exit']==0 and row['result']=='executed' and case['verified'],key+' VM execution')
 manifest=rd(p/'media.sha256')
 assert '180074dcea738147290bab48d5720cc3b40bdbe8d9cbdaa30a8dc3ca9a880600  r5/' in manifest
 assert '02d2869812faf3d166b7a72060ec1a12105654c91c2237a5b20c5dd37c8938c9  r6/' in manifest
 cmd=case[case['fw']]['command']
 assert cmd[cmd.index('-nic')+1]=='none' and 'addr.type=unix' in cmd[cmd.index('-netdev')+1] and cmd.count('-netdev')==1
 if key=='is24-tty':
  text=rd(p/'ttywrite.txt')
  assert 'Not found' in rd(p/'terminal.txt')
 else:text=rd(p/'upgrade.stderr')
 verify(text.count('Not found')==n,key+' Not found count '+str(n))
 assert 'installed' in rd(p/'upgrade.stdout') and '2.0.2-5 to 2.0.2-6' in rd(p/'upgrade.stdout')
 if (p/'upgrade.rc').is_file():
  assert rd(p/'upgrade.rc').strip()=='0'
  assert rd(p/'before.hashes')==rd(p/'after.hashes')
  after=js(p/'after.rpc')
  assert after['package_release']==6 and not after['enabled'] and not after['firewall_present'] and not after['stale']
  assert not js(p/'after.main') and js(p/'after.setup')['proxy-guard-setup']['instances']['instance1']['running']
  if key=='is24-registered2': assert js(p/'registered.main')['proxy-guard']['instances']['instance1']['running']
  else: assert not js(p/'before.main')
  if key=='is24-setupoff2': assert not js(p/'setupoff.setup')
 else:
  m=js(p/'upgrade.json')
  assert m['rc']==0
  b=js(p/'before.json')
  d=js(p/'disabled.json' if key=='is24-offlive' else p/'upgraded.json')
  assert b['configs']==d['configs']==js(p/'upgrade-start.json')['hashes']
  assert b['status']['package_release']==5 and d['status']['package_release']==6
  assert bool(js(p/'upgrade-start.json')['service'])==(n==0)
  guard=key in ['is24-offlive','is24-guard','is24-guardcheck']
  for state in ['upgraded','recovered']:
   v=js(p/(state+'.json'))
   assert len(v['main'])==4 and len(v['setup'])==1 and not v['status']['stale'] and v['status']['heartbeat']['allowed']
   assert v['status']['enforcement']==('allowing' if guard else 'off')
  denied=js(p/'denied.json')
  assert denied['heartbeat']['allowed'] is False and denied['enforcement']==('blocked' if guard else 'off')
  data=[json.loads(x)for x in rd(p/'traffic.jsonl').splitlines()]
  assert data[-3][2]==[True]*4 and data[-2][2]==[not guard]*4 and data[-1][2]==[True]*4
  verify(True,key+' actual four-way traffic: normal/denied/recovered, config hash, 4 main + 1 setup processes')
trace=rd(root/'is24-diagnostic/init.trace')
verify('ubus call service delete { "name": "proxy-guard-setup" } rc=0' in trace and 'ubus call service delete { "name": "proxy-guard" } rc=252' in trace and trace.count('preinst upgrade 2.0.2-5')==2,'preinst two service calls and return codes')
v=rd(root/'is24-tty/process.txt').splitlines()
for row in v:
 if 'Not found' in row:
  pid=row.split()[0];break
else:raise RuntimeError(v)
verify(any(x.startswith(pid+' ') and 'execve("/bin/ubus"' in x and '"service", "delete"' in x and 'proxy-guard\\' in x for x in v) and any(x.startswith(pid+' ') and 'exited with 4' in x for x in v),'same ubus PID '+pid+' emitted warning and exited 4 with tty stderr')
src=rd(root/'is24-syscall/process.txt').splitlines()
k=next(x.split()[0] for x in src if '"service", "delete"' in x and 'proxy-guard-setup' not in x)
verify(any(x.startswith(k+' ') and 'exited with 252' in x for x in src),'redirected ubus PID '+k+' exited 252')
print('PASS all checks')
PY
set -eu
python3 -B - <<'PY'
import json
from pathlib import Path as P
def js(p):return json.loads(p.read_text())
rows=[]
for case in ['offlive','stoppedmonitor','monitor','guard','guardcheck']:
 d=P('证据')/('is24-'+case)
 if not d.exists():continue
 timing=js(d/'upgrade.json')
 start=timing['start'];finish=timing['finish']
 data=[json.loads(x) for x in (d/'traffic.jsonl').read_text().splitlines()]
 saved=[]
 for n,(a,b,flow) in enumerate(data):
  flag='initial' if n==0 else 'healthy' if n==len(data)-3 else 'denied' if n==len(data)-2 else 'recovery' if n==len(data)-1 else 'during_opkg' if a<=finish and b>=start else 'after_opkg'
  saved.append('\t'.join(map(str,(flag,round(a-start,4),round(b-start,4),*map(int,flow)))))
 (P(case+'-流量.tsv')).write_text('阶段\t相对升级开始的发起时间 s\t相对升级开始的结束时间 s\tIPv4 TCP\tIPv4 UDP\tIPv6 TCP\tIPv6 UDP\n'+'\n'.join(saved)+'\n')
 main=data[1:-2]; interrupted=[i for i,x in enumerate(main) if not all(x[2])]
 print(case,'n',len(main),'opkg',round(finish-start,3),'failed',len(interrupted))
 if interrupted:
  i,j=interrupted[0],interrupted[-1]
  assert i>0 and j+1<len(main)
  print('last_ok',round(main[i-1][1]-start,3),'first_fail',round(main[i][0]-start,3),'last_fail',round(main[j][0]-start,3),'next_ok',round(main[j+1][1]-start,3),'ok_gap',round(main[j+1][1]-main[i-1][1],3),'after_opkg',round(main[j+1][1]-finish,3))
  print('confirmed heartbeat',js(d/'upgraded.json')['status']['heartbeat']['successes'],'last_success time', round(js(d/'upgraded.json')['status']['heartbeat']['last_success_uptime']-start,3))
 if (d/'policy-states.jsonl').exists():
  captures=[json.loads(x) for x in (d/'policy-states.jsonl').read_text().splitlines()]
  prev=None
  for a,b,rc,hashid in captures:
   if hashid!=prev:
    print('nft',round(a-start,3),rc,hashid)
   prev=hashid
PY
