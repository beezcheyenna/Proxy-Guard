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
import json,csv,hashlib,itertools,collections,re,sys
def tsv(f):return list(csv.DictReader(P(f+'.tsv').open(),delimiter='\t'))
def review(f):return tsv('evidence/report/'+f)
def audit(f):return tsv('checks/'+f)
def checked(f,n):
 arr=audit(f);assert len(arr)==n,(f,len(arr))
 return arr
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def log(p):return [json.loads(l)for l in p.read_text().splitlines() if l.endswith('}')]
def write(f,title,data):
 with P('checks',f+'.tsv').open('w') as d:
  w=csv.writer(d,delimiter='\t',lineterminator='\n');w.writerow(title.split());w.writerows(data)
r10='33e901fd48a2daef69993ec831035b629fa4e4d3cc8aeba52b8889bf75bbccc3'
r9='5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b'
p=P('evidence')
classes=collections.Counter()
for a in checked('全部截图',892):
 f=P('output',a['file']); assert sha(f)==a['sha']
 classes[a['group']]+=1
assert sum(classes.values())==892
prev={f.relative_to((_lab_root + '/sources/2.0.2/r10/output/playwright')).as_posix() for f in P((_lab_root + '/sources/2.0.2/r10/output/playwright')).glob('*/*/*.png') if f.parts[-3] in {'active','dialogs','forms','langs','save','timing','wizard'}}
cur={f.relative_to('output/playwright').as_posix()for f in P('output/playwright').glob('*/*/*.png')}
newfile='active/is24/is24-rollback-1440.png'
print('base screen positions',len(prev),len(cur),'only before',len(prev-cur),'extra',len(cur-prev))
assert len(cur)==656 and prev-cur=={newfile} and not cur-prev and P('output/focus/is24/is24-rollback-1440.png').exists()
for name,count in [('layout',280),('extra-layout',980),('弹窗测量',112)]:
 assert all(float(x['overflow'])==0 for x in checked(name,count))
for name,n in [('checkbox',540),('extra-checkbox',2100)]:
 print(name,n,'max delta',max(abs(float(q['centerDelta']))for q in checked(name,n)))
assert len(tsv('输入框测量'))==860
assert len(checked('metrics',6016))==6016
assert all(x['empty']==x['copyEnabled']=='1' and x['replaceEnabled']==x['statusChanged']==x['notificationsAdded']==x['copyEvents']=='0'for x in checked('api-copy',20))
assert len([x for x in checked('narrow',72) if x['field']=='proxy_client'and x['value']=='auto'])==18
print('UI evidence, API empty-field and select labels verified')
guard=json.loads((p/'guard/summary.json').read_text())
assert guard['r10_sha256']==r10 and len(guard['results'])==6
upgrades=[]
for k,o in guard['results'].items():
 d=p/'guard'/k
 assert o['exit']==0 and r10 in (d/'media.sha256').read_text() and r9 in (d/'media.sha256').read_text()
 for f in ['first','upgrade']:
  assert '(Not found)' not in ((d/(f+'.stderr')).read_text()+(d/(f+'.stdout')).read_text())
 warn='resolve_conffiles' in (d/'upgrade.stderr').read_text()
 upgrades.append([k,o['exit'],o['samples'],o['nft_present'],o['nft_samples'],o.get('blocked_samples',''),int(warn),0,o['opkg_seconds'],o.get('full_success_sample_gap','')])
write('upgrades','group rc samples nftPresent nftSamples blocked_samples conffile_notice not_found opkg_s full_echo_sample_gap_s',upgrades)
print('r9 upgrade, preserved config notice',sum(q[6] for q in upgrades))
assert len(review('removal'))==15 and all(x['rc']=='0' and (x['stderrNF']=='True')==(x['event']in('force-disabled','remove-disabled')) and x['netUnchanged']=='True' and x['policy']=='False' for x in review('removal'))
assert len(review('tls'))==108
assert len([x for x in review('package') if x['file'].startswith('data/')])==105
assert all(x['sameMode']=='1' for x in review('package'))
assert len([x for x in review('package')if x['sameBytes']=='0'])==5
t=review('traffic')
assert len(t)==108 and len(set(v['id'] for v in t))==27
assert len(set((v['fw'],v['client'])for v in t if v['id'].startswith('matrix-')))==21
assert all((v['probes'],v['echo'],v['arrivals'],v['duplicates'])==('8','0','0','0')if v['stage']=='failure'else (v['probes'],v['echo'],v['arrivals'],v['duplicates'])==('8','8','8','0')for v in t)
assert len(set((v['id'],v['stage'])for v in t))==108
print('matrix 216/216 blocked, 648/648 echoed once')
for v in audit('rates'):
 assert v['failed']==v['wrong_count']=='0'
assert sum(int(v[k])for v in checked('rates',2)for k in ['tcp','udp','short'])==12681
assert all(v['count']==str(181) and v['failed']=='0'for v in checked('ping',16) if v['period']=='watch')
assert sum(int(x['probes'])for x in checked('steady',2))==1504
assert sum(int(x['keep_ok'])for x in audit('steady'))==1479 and all(x['http204']==x['http']=='112'and x['unpaired']==x['keep_unpaired']=='0'and x['probes']==x['echoes']for x in audit('steady'))
for k in ('trace-guard','trace-monitor','trace-off','reference-r9'):
 t=[i for i in review('traces')if i['id']==k]
 ctrl=k in ('trace-monitor','trace-off')
 assert len(t)==(8 if ctrl else 12) and all(int(i['failed'])==0 if ctrl else float(i['success_probe_gap_s'])>0 for i in t)
w=[v for v in audit('reload-windows')if v['id']=='trace-guard']
assert len(w)==3 and sum(int(a['new_sends'])for a in w)==104 and all(a['received_all_time']=='0'for a in w)
assert sum(int(a['all_inside'])for a in w)==sum(int(a['arrived_from_before'])for a in w)==4
print('interval, steady and firewall timeline verified')
run=review('runs')
print('group totals',collections.Counter(x['outcome'] for x in run))
assert all(x['outcome'] in ('fixture-error','pass','review') for x in run)
excluded=[x['id'] for x in run if x['outcome']=='fixture-error']
assert sorted(excluded)==['life-ow24-fresh','trace-fixed','trace-rate']
included={x['id']:x for x in run if x['outcome']!='fixture-error'}
assert len(included)==len(run)-3
for key,g in included.items():
 assert g['isolated']==g['ipk']=='1' and g['exit']=='0' and g['result']=='executed'
 base=p/'vm/runs'/g['run']; t=json.loads((base/'case.json').read_text()); assert t['code']==key and t['result']=='executed'
 assert t['variant']==('r9' if key in ('reference-r9','reference-flow-r9','reference-restart-r9')else'r10')
 if key.startswith('life-'):
  assert r10 in (base/'media.sha256').read_text()
  assert t['verified'] and all(a==0 for a in t['tests'].values())
 else:
  assert (r9 if t['variant']=='r9' else r10)in (base/g['fw']/'verify.txt').read_text()
 for guest in [g['fw']]+(['peer']if g['scene']=='bootpair'else []):
  q=t[guest];cmd=q['command']
  assert '-nodefaults'in cmd and cmd[cmd.index('-nic')+1]=='none'and q['exit']==0
  links=[cmd[i+1]for i,z in enumerate(cmd)if z=='-netdev']
  assert len(links)==(2 if g['scene']=='bootpair'else 1) and all(x.startswith('stream,') and ('addr.type=unix,addr.path=' + _lab_root + '/projects/2.0.2-r10/vm/staging/')in x for x in links)
checks=review('checks')
problems=[z for z in checks if z['good']!='1']
print('FAILED ASSERTIONS',[(q['id'],q['label']) for q in problems])
assert set(x['id']for x in run if x['outcome']=='review')==set(q['id']for q in problems)
write('failed','id label seen expected',[(q['id'],q['label'],q['seen'],q['expected']) for q in problems])
assert all(x['silent_echo']==x['silent_arrived']=='0'for x in audit('traffic-recheck'))
print('effective assertions',len([v for v in checks if v['id'] in included]),'all rows',len(checks))
if '--final' in sys.argv:
 assert len(included)==92 and sum(x.startswith('life-')for x in included)==21
 assert 'recheck-patient-peer'in included and 'reference-flow-r9'in included and 'recheck-flow-r10'in included
 for group in ['matrix','start','features','extra6','plus']:
  plan=json.loads((p/'recheck'/(group+'.json')).read_text())
  assert set(x[0]for x in plan)<=included.keys()
 assert len(checked('pairs',1))==1 and audit('pairs')[0]['all']=='132' and audit('pairs')[0]['arrived_all']=='0'
 assert len(checked('switch',3))==3
 for q in checked('recovery',16):
  assert int(q['sends'])>=2 and q['received_before_release']==q['echo_during']=='0'
 vms=audit('vms')
 print('verified process counts',collections.Counter(z['category']for z in vms))
 assert len(vms)==142 and len(set(z['pid']for z in vms))==142
 assert len(list((p/'vm/runs').glob('*/case.json')))==len(run)
 assert all(q['rc']=='0'for q in vms)
 assert max(int(q['countAtStart'])for q in vms)<=8 and max(vms,key=lambda q:float(q['end']))['countAtExit']=='0'
 print('all planned groups complete')
