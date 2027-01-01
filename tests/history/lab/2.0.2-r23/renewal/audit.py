if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
from hashlib import sha256
import json,csv,sys,re
def read(p):return json.loads(p.read_text())
root=P.cwd()
checked=[];counts=Counter();seen=Counter()
candidate=sha256(next(P('candidate').glob('*.ipk')).read_bytes()).hexdigest()
prior=sha256(next(P('vm/prev').glob('*.ipk')).read_bytes()).hexdigest()
assert candidate=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec' and prior=='5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c'
for section in ['vm','ui/vm','client','series','renew','load','synced']:
 for p in sorted(P(section,'runs').glob('*/case.json')):
  c=read(p);fw=c['fw'];case=p.parent.name
  seen[c['result']]+=1
  if c['result']!='executed':continue
  assert c['verified'] and fw in ('ow24','is24')
  counts[section]+=1
  if section=='vm':
   inst=read(p.parent/fw/'evidence/install.json')
   h=inst['package_sha256']
   assert inst['release']==23
  elif section=='ui/vm':
   assert c['r22']==prior;h=c['r23']
  else:h=c['ipk']
  ctrl=section=='synced' and c['scenario'].endswith('-prev')
  assert h==(prior if ctrl else candidate)
  assert c['variant']==('2.0.2-r22' if ctrl else '2.0.2-r23')
  for machine in ([fw,'browser']if section=='ui/vm'else[fw]):
   m=c[machine];cmd=m['command']
   assert m['boot'] and m['exit']==0 and m['stopped']>=m['started']
   assert cmd[0]=='qemu-system-x86_64' and '-nodefaults'in cmd and cmd.count('-nic')==1 and cmd[cmd.index('-nic')+1]=='none'
   net=[cmd[i+1] for i,v in enumerate(cmd) if v=='-netdev']
   stage=root/('ui/vm' if section=='ui/vm'else 'vm')/'staging'
   assert len(net) in (1,2)
   assert not any(x.startswith(('tap,','bridge,','user,','socket,listen=','vde,','vhost-user,'))for x in cmd)
   for line in net:
    assert line.startswith('stream,') and ',addr.type=unix,addr.path='+str(stage)+'/' in line
    assert re.search('/[0-9a-f]{8}/(link|transport)$',line)
   for x in m['base_chain']:
    path=P(x)
    assert path.is_file() and not (path.stat().st_mode&0o222)
   checked.append(dict(lab=section,case=case,fw=fw,role=machine,program=c['client'],version=c['variant'],scenario=c['scenario'],sha256=h,boot=m['boot'],exit=m['exit'],network='Unix sockets only',base=P(m['base_chain'][0]).name,temporary_disks_removed=all(not P(x.split('addr.path=')[-1]).parent.exists()for x in net)))
print('status',dict(seen),'groups',dict(counts),'total guests',len(checked))
if '--final'in sys.argv:
 assert counts==Counter({'vm':8,'ui/vm':2,'client':25,'series':2,'load':2,'renew':2,'synced':8})
 assert seen==Counter({'executed':49}) and len(checked)==51
 assert {r['fw']for r in checked if r['program']=='nkr' and '-restart-' in r['case']}=={'is24','ow24'}
 assert all(r['temporary_disks_removed']for r in checked)
 for q in ['vm','ui/vm']:
  assert not [p for p in P(q,'staging').iterdir() if p.is_dir()]
  states=[json.loads(x)for x in P(q,'logs/vm.jsonl').read_text().splitlines()]
  assert max(x['count']for x in states)<=8 and all(x['event'] not in ['excess-abort','external-excess']for x in states)
 with open('logs/isolation.tsv','w')as f:
  w=csv.DictWriter(f,fieldnames=checked[0].keys(),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(checked)
 print('PASS guest boot, package identity, isolation, read-only base images, clean shutdown and overlay cleanup')
