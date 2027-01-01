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
assert candidate==read(P('candidate/result.json'))['sha256']=='d4a0ee4f706b9a168220cfdb132f87c22aa2b760ec84695a085299f589a20fb9' and prior=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
for section in ['pw27','extra27','stress27','strict27','policy27','vm','ui/vm','client','series','renew','load','synced']:
 for p in sorted(P(section,'runs').glob('*/case.json')):
  c=read(p);fw=c['fw'];case=p.parent.name
  seen[c['result']]+=1
  if c['result']=='in-progress':continue
  retried=c['result']=='incomplete' and case.endswith('-74545214') and c['scenario']=='authenticated' and section=='vm' and fw=='ow24'
  assert retried or (c['result']=='executed' and c['verified']),case
  assert fw in ('ow24','is24')
  if not retried:counts[section]+=1
  if section in {'pw27','extra27','stress27','strict27','policy27'}:assert c['experiment']
  if section=='vm':
   inst=read(p.parent/fw/'evidence/install.json')
   h=inst['package_sha256']
   assert inst['release']==1 and inst['package']=='2.1.0-1'
   if retried:assert c['tests']==dict(install=0,module=0,authenticated=1)
   else:assert c['tests'] and not any(c['tests'].values())
  elif section=='ui/vm':
   assert c['r23']==prior;h=c['candidate']
   assert c['steps'] and not any(c['steps'].values())
  else:h=c['ipk']
  ctrl=section=='synced' and c['scenario'].endswith('-prev')
  assert h==(prior if ctrl else candidate)
  assert c['variant']==('2.0.2-r23' if ctrl else '2.1.0-r1')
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
   checked.append(dict(lab=section,case=case,completion=c['result'],fw=fw,role=machine,program=c['client'],version=c['variant'],scenario=c['scenario'],sha256=h,boot=m['boot'],exit=m['exit'],network='Unix sockets only',base=P(m['base_chain'][0]).name,temporary_disks_removed=all(not P(x.split('addr.path=')[-1]).parent.exists()for x in net)))
print('status',dict(seen),'groups',dict(counts),'total guests',len(checked))
if '--final'in sys.argv:
 assert counts==Counter({'pw27':6,'extra27':2,'stress27':2,'strict27':2,'policy27':2,'vm':10,'ui/vm':2,'client':25,'series':2,'load':2,'renew':2,'synced':8})
 assert seen==Counter({'executed':65,'incomplete':1}) and len(checked)==68
 assert {row['case'][-8:]for row in checked if row['lab']=='vm' and row['scenario']=='authenticated' and row['completion']=='executed'}>={'8f552e91','012bf5cc'}
 assert {(row['scenario'],row['fw']) for row in checked if row['lab']=='vm' and row['completion']=='executed' and row['scenario']!='cache-port-control'}=={(s,fw)for s in ('fresh','upgrade','authenticated','cache') for fw in ('is24','ow24')}
 assert {r['fw']for r in checked if r['program']=='nkr' and '-restart-' in r['case']}=={'is24','ow24'}
 assert all(r['temporary_disks_removed']for r in checked)
 ram=P(P('logs/work').read_text().strip())
 for path in [ram/'machine',ram/'ui']:assert not list(path.iterdir())
 for q in ['vm','ui/vm']:
  assert not [p for p in P(q,'staging').iterdir() if p.is_dir()]
  states=[json.loads(x)for x in P(q,'logs/vm.jsonl').read_text().splitlines()]
  assert max(x['count']for x in states)<=8 and all(x['event'] not in ['excess-abort','external-excess']for x in states)
 with open('logs/isolation.tsv','w')as f:
  w=csv.DictWriter(f,fieldnames=checked[0].keys(),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(checked)
 print('PASS guest boot, package identity, isolation, read-only base images, clean shutdown and overlay cleanup')
