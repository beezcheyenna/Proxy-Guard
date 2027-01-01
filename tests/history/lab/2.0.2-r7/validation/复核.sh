[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd checks
python3 -B - <<'PY'
import json, hashlib
from pathlib import Path as P
def rd(p):return p.read_text()
def js(p):return json.loads(rd(p))
def must(test,note):
 if not test:raise RuntimeError(note)
 print('PASS',note)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
runs={r['id']:r for r in js(P('summary.json'))}
live={'offlive','guard','monitor','stoppedmonitor','guardblocked','stoppedguard'}
fault={'errorquery','errormixed','errorstop','errorbus'}
required={'is24-'+s for s in live|fault|{'setupoff','baseline','tty'}}|{'ow24-baseline'}
assert required<=runs.keys(), required-runs.keys()
scripts=P('scripts')
assert (scripts/'r7.preinst').read_bytes()!=(scripts/'r6.preinst').read_bytes()
for h in ('postinst','postrm','prerm'):assert sha(scripts/('r6.'+h))==sha(scripts/('r7.'+h))
for key in sorted(required):
 row=runs[key];p=P(key)
 case=js(p/'case.json'); name=case['scenario']
 assert row['test']==row['exit']==0 and row['result']=='executed' and case['verified'],row
 manifest=rd(p/'media.sha256')
 assert '02d2869812faf3d166b7a72060ec1a12105654c91c2237a5b20c5dd37c8938c9  r6/' in manifest and 'da91e9d06817564198d19d5e88b570cc372965049e706d28684be1a125fb75f8  r7/' in manifest
 cmd=case[case['fw']]['command']
 for line in manifest.splitlines():
  hashval,fn=line.split('  ',1)
  if not fn.endswith('.ipk') and fn not in ('r6.json','r7.json'):assert sha(P('runner/guest')/fn)==hashval,fn
 assert cmd[cmd.index('-nic')+1]=='none' and 'addr.type=unix' in cmd[cmd.index('-netdev')+1] and cmd.count('-netdev')==1
 text=rd(p/'upgrade.stderr') if name!='tty' else rd(p/'terminal.txt')
 success=name!='errorstop'
 if name not in fault:
  assert 'Not found' not in text+rd(p/'upgrade.stdout')
  if name=='tty':assert 'Version: 2.0.2-7' in text and 'PASS disabled upgrade' in text
  if name not in live:
   assert rd(p/'new-tr')=='{}' and rd(p/'pretty').strip().startswith('{')
   if name!='tty':assert text==''
  assert 'installed' in rd(p/'upgrade.stdout') and '2.0.2-6 to 2.0.2-7' in rd(p/'upgrade.stdout')
 if name not in live:
  assert (rd(p/'upgrade.rc').strip()=='0')==success
  assert rd(p/'before.hashes')==rd(p/'after.hashes')
  after=js(p/'after.rpc')
  assert after['package_release']==(7 if success else 6) and not after['enabled'] and not after['firewall_present'] and not after['stale']
  assert js(p/'after.setup')['proxy-guard-setup']['instances']['instance1']['running']
  if name in fault:
   assert len(rd(p/'injected.txt').splitlines())==1
   if name!='errorbus':assert 'Command failed: ubus call service delete { "name": "proxy-guard" } (Not found)' in text
   if name=='errormixed':assert 'missing-test-input' in text
   if name in ('errorbus','errorquery'):assert 'Failed to connect to ubus' in text
   if name=='errorstop':assert 'preinst' in text.lower() and '2.0.2-6' in rd(p/'pkg.status')
   must(True,key+' diagnostic visible, expected opkg status and config')
  else:
   assert not js(p/'after.main') and not js(p/'before.main')
   assert rd(p/'generation.before')!=rd(p/'generation.after') and rd(p/'generation.after').strip()
   if name=='setupoff':assert not js(p/'setupoff.setup')
   if name=='tty':
    t=rd(p/'process.txt')
    assert 'Not found' in t and 'exited with 252' in t and t.count('"/etc/init.d/proxy-guard", "stop"')==1 and t.count('"/etc/init.d/proxy-guard-setup", "stop"')==1
    assert '"cmp", "-s"' in t and t.count('"service", "list"')==3 and t.strip().endswith('exited with 0 +++')
   must(True,key+' correct STOP, no spurious warning, config and RPC intact')
  continue
 m=js(p/'upgrade.json')
 assert m['rc']==0
 b=js(p/'before.json')
 d=js(p/('disabled.json' if name=='offlive' else 'upgraded.json'))
 assert b['configs']==d['configs']==js(p/'upgrade-start.json')['hashes']
 assert b['status']['package_release']==6 and d['status']['package_release']==7
 assert bool(js(p/'upgrade-start.json')['service'])==(name not in ('offlive','stoppedmonitor','stoppedguard'))
 guard='monitor' not in name
 for state in ['upgraded','recovered']:
  v=js(p/(state+'.json'))
  assert len(v['main'])==4 and len(v['setup'])==1 and not v['status']['stale'] and v['status']['heartbeat']['allowed']
  assert v['status']['enforcement']==('allowing' if guard else 'off')
 denied=js(p/'denied.json')
 assert denied['heartbeat']['allowed'] is False and denied['enforcement']==('blocked' if guard else 'off')
 data=[json.loads(x)for x in rd(p/'traffic.jsonl').splitlines()]
 assert data[-3][2]==[True]*4 and data[-2][2]==[not guard]*4 and data[-1][2]==[True]*4
 if name in ('monitor','stoppedmonitor','offlive'):assert not any(row['failed'])
 if name in ('guard','stoppedguard','guardblocked'):
  nft=[json.loads(line)for line in rd(p/'policy-states.jsonl').splitlines()]
  assert nft and all(t[2]==0 for t in nft)
  print(key,len(nft),'nft samples')
 if name in ('stoppedguard','guardblocked'):
  cut=js(p/'blocked-through.json')
  assert cut['uptime']>m['finish']
  assert js(p/'still-blocked.json')['enforcement']=='blocked'
  assert all(not any(x[2]) for x in data[1:cut['count']+1])
  assert row['n']>0 and row['failed']==[row['n']]*4
  print(key,cut['count'],'blocked tests x 4,',row['n'],'during opkg')
 must(True,key+' actual 4 traffic types healthy / failure / recovered, config hash, 4 main + 1 setup')
print('All',len(required),'scenarios verified.')
PY
cd ..
set -eu
python3 -B - <<'PY'
import json
from pathlib import Path as P
def js(p):return json.loads(p.read_text())
rows=[]
for case in ['offlive','stoppedmonitor','monitor','guard','stoppedguard','guardblocked']:
 d=P('checks')/('is24-'+case)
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
 if interrupted and case not in ('stoppedguard','guardblocked'):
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
