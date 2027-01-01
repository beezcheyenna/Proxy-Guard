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
r10='ac2a845f0fdd3738507b26fbe5a77ad7fbc4291e0d4080b803ec65951e78a905'
r9='5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b'
p=P('evidence')
classes=collections.Counter()
for a in audit('全部截图'):
 f=P('output',a['file']); assert sha(f)==a['sha']
 classes[a['group']]+=1
assert sum(classes.values())==len(list(P('output').rglob('*.png')))>=831
assert len(audit('图片目录'))>=657
assert len(audit('extra-图片目录'))==102
for name,count in [('layout',280),('extra-layout',980),('弹窗测量',114)]:
 assert all(float(x['overflow'])==0 for x in checked(name,count))
for name,n in [('checkbox',540),('extra-checkbox',2100)]:
 print(name,n,'max delta',max(abs(float(q['centerDelta']))for q in checked(name,n)))
assert len(tsv('输入框测量'))==860
assert len(checked('metrics',6016))==6016
assert all(x['empty']=='1' and x['copyEnabled']==x['replaceEnabled']==x['statusChanged']==x['notificationsAdded']==x['copyEvents']=='0'for x in checked('api-copy',20))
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
assert len(review('removal'))==15 and all(x['rc']=='0' and x['stderrNF']==x['stdoutNF']=='False' and x['netUnchanged']=='True' and x['policy']=='False' for x in review('removal'))
assert len(review('tls'))==108
assert sum(x['path'].startswith('data/') for x in audit('package'))==105
assert sum(int(x['changed']) for x in audit('package'))==9
t=review('traffic')
assert len(t)==108 and len(set(v['id'] for v in t))==27
assert len(set((v['fw'],v['client'])for v in t if v['id'].startswith('matrix-')))==21
assert all((v['probes'],v['echo'],v['arrivals'],v['duplicates'])==('8','0','0','0')if v['stage']=='failure'else (v['probes'],v['echo'],v['arrivals'],v['duplicates'])==('8','8','8','0')for v in t)
assert len(set((v['id'],v['stage'])for v in t))==108
print('matrix 216/216 blocked, 648/648 echoed once')
for v in audit('rates'):
 assert v['failed']==v['wrong_count']=='0'
rates=checked('rates',2)
assert all(int(i[k])>0 for i in rates for k in ('tcp','udp','short'))
assert all(int(v['count'])>=178 and v['failed']=='0' for v in checked('ping',16) if v['period']=='watch')
for i in checked('steady',2):
 assert float(i['seconds'])>=180 and int(i['keep_ok'])>0 and i['keep_ok']==i['keep'] and i['http204']==i['http'] and int(i['http'])>0
 assert i['unpaired']==i['keep_unpaired']=='0' and int(i['echoes'])>0 and i['probes']==i['echoes']
for k in ('trace-guard','trace-monitor','trace-off'):
 t=[i for i in review('traces')if i['id']==k]
 ctrl=k in ('trace-monitor','trace-off')
 assert len(t)==(8 if ctrl else 12) and all(int(i['failed'])==0 if ctrl else float(i['success_probe_gap_s'])>0 for i in t)
w=[v for v in audit('reload-windows')if v['id']=='trace-guard']
delayed=checked('reload-retries',4)
assert len(w)==3 and all(int(a['new_sends'])>0 and a['received_during']==a['all_inside']==a['arrived_from_before']=='0' for a in w)
for x in w:
 assert int(x['received_all_time'])==int(x['echo'])==sum(y['round']==x['n'] for y in delayed)
assert all(float(y['blocked_upper_s'])<float(y['allowing_s'])<=float(y['connect_s'])<=float(y['app_send_s'])<float(y['arrival_s']) for y in delayed)
assert len(checked('reload-confirmed',3))==3
print('interval, steady and firewall timeline verified')
run=review('runs')
print('group totals',collections.Counter(x['outcome'] for x in run))
assert [x['id'] for x in run if x['outcome']!='pass']==['life-ow24-diagnostic']
ex,=[x for x in run if x['outcome']=='fixture-error']
assert ex['ipk']==ex['isolated']=='1' and ex['exit']=='0'
included={x['id']:x for x in run if x['outcome']=='pass'}
assert len(included)==len(run)-1
probe=included['life-ow24-diag-recheck']
ev=p/'vm/runs'/probe['run']/'ow24/evidence'
text=(ev/'diag-recheck.log').read_text()
assert text.count('opkg 255 stderr preserved True')==3 and 'PASS uninstall after repair' in text
for code in (41,42,43):
 err=(ev/('error-'+str(code)+'.stderr')).read_text()
 assert 'not removing package' in err and 'prerm script failed' in err
 assert ('(Not found)' in err)==(code in [41,43])

for key,g in included.items():
 assert g['isolated']==g['ipk']=='1' and g['exit']=='0' and g['result']=='executed'
 base=p/'vm/runs'/g['run']; t=json.loads((base/'case.json').read_text()); assert t['code']==key and t['result']=='executed'
 assert t['variant']=='r10'
 if key.startswith('life-'):
  assert r10 in (base/'media.sha256').read_text()
  assert t['verified'] and all(a==0 for a in t['tests'].values())
 else:
  assert r10 in (base/g['fw']/'verify.txt').read_text()
 for guest in [g['fw']]+(['peer']if g['scene']=='bootpair'else []):
  q=t[guest];cmd=q['command']
  assert '-nodefaults'in cmd and cmd[cmd.index('-nic')+1]=='none'and q['exit']==0
  links=[cmd[i+1]for i,z in enumerate(cmd)if z=='-netdev']
  assert len(links)==(2 if g['scene']=='bootpair'else 1) and all(x.startswith('stream,') and ('addr.type=unix,addr.path=' + _lab_root + '/projects/2.0.2-r10/vm/staging/')in x for x in links)
checks=review('checks')
problems=[z for z in checks if z['good']!='1']
print('FAILED ASSERTIONS',[(q['id'],q['label']) for q in problems])
assert not problems
write('failed','id label seen expected',[(q['id'],q['label'],q['seen'],q['expected']) for q in problems])
assert all(x['silent_echo']==x['silent_arrived']=='0'for x in audit('traffic-recheck'))
print('effective assertions',len([v for v in checks if v['id'] in included]),'all rows',len(checks))
if '--final' in sys.argv:
 assert len(included)==90 and sum(x.startswith('life-')for x in included)==22
 plan=json.loads((p/'recheck/queue.json').read_text())
 expected=set(x[0]for x in plan)|{'life-ow24-fresh','trace-guard','matrix-ow24-p2x','extra-restart','life-ow24-diag-recheck'}
 assert expected==included.keys(),expected^included.keys()
 assert len(checked('pairs',1))==1 and int(audit('pairs')[0]['all'])>0 and audit('pairs')[0]['arrived_all']=='0'
 assert len(audit('restart'))==4
 assert len(checked('switch',3))==3
 for q in checked('recovery',8):
  assert int(q['sends'])>=2 and q['received_before_release']==q['echo_during']=='0'
 vms=audit('vms')
 print('verified process counts',collections.Counter(z['category']for z in vms))
 assert len(vms)==len(run)+3+26+4+4+6+12 and len(set(z['pid']for z in vms))==len(vms)
 assert len(list((p/'vm/runs').glob('*/case.json')))==len(run)
 assert all(q['rc']=='0'for q in vms)
 assert max(int(q['countAtStart'])for q in vms)<=8 and max(vms,key=lambda q:float(q['end']))['countAtExit']=='0'
 print('all planned groups complete')
