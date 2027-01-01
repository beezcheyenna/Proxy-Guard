if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,hashlib,re,os,sys,csv
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);tag=o.name
assert w==P.cwd() and w in o.parents
dest=o/'results';dest.mkdir(exist_ok=True)
def read(f):return json.loads(f.read_bytes())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def machine(d,arm=False):
 m=read(d/'manifest.json');assert m['ok'] and m['stopped']and m['powered_off']and not m['status']and not m.get('error'),d
 if arm:assert m['accel']=='tcg'
 else:assert m['kvm']['enabled']
 return m
def table(n,rows):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='')as f:
  t=csv.DictWriter(f,list(rows[0]));t.writeheader();t.writerows(rows)
checks=read(o/'package-check.json');vms={};components={};arm=[];browser=[];tests=[]
for fw in ('ow24','ow25','im24','im25','is24','is25'):
 d,=list((o/'setup').glob(fw+'-probe-*'))
 m=machine(d)
 version=re.search(r"^DISTRIB_DESCRIPTION='(.*)'",(d/'identity.txt').read_text(),re.M)[1]
 status=json.loads((d/'status.json').read_text().removeprefix('proxy_guard\n'))
 assert status['version']=='2.0.0' and status['enforcement']=='off' and not status['enabled']
 assert 'nft OK' in (d/'probe.log').read_text()
 vms[fw]=dict(target='x86_64',distribution=version,virtualization='KVM',package_manager='opkg'if fw.endswith('24')else'apk',run=d.name,boot_verified=True,initial_state='off',status_sha256=sha(d/'status.json'))
 if fw.startswith('ow'):
  d,=list((o/'runs').glob(fw+'-components-*'))
  m=machine(d)
  details={}
  for k in ('auxiliary','units','more-ucode','lock'):
   f=d/(k+'.log')
   lines=[x for x in f.read_text().splitlines()if x.startswith('PASS')]
   assert lines and not any(x.startswith('FAIL')for x in f.read_text().splitlines())
   details[k]=dict(pass_messages=len(lines),sha256=sha(f))
  components[fw]=dict(run=d.name,results=details)
for arch in ['aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76']:
 for ver in ('24','25'):
  family='g' if arch.endswith('generic') else arch.rsplit('-',1)[-1]
  roots=sorted((o/'arm').glob('arm'+ver+'-full'+tag+family+'-*'))
  assert len(roots)==2,roots
  first,second=roots
  a,b=machine(first,True),machine(second,True)
  s=(first/'install.log').read_text()
  assert 'PASS ARM native timed permit '+arch in s and 'PASS disabled' in s and 'PASS Observe' in s
  assert '2.0.0' in (second/'boot.log').read_text() and (second/'uninstall.log').stat().st_size
  assert a['sha256']==b['sha256'] and a['cpu']==b['cpu'] and 'armsr/armv8'in(first/'identity.log').read_text()
  arm.append(dict(architecture=arch,firmware=vms['ow'+ver]['distribution'],system='armsr/armv8',virtualization='QEMU TCG',cpu=a['cpu'],package_manager='opkg'if ver=='24'else'apk',extra_arch_in_guest=family!='g',installed=True,rpc_status='off',kernel_permits=True,rebooted=True,uninstalled=True,installer_run=first.name,reboot_run=second.name,media_sha256=a['sha256']))
for suffix in ('fields','drafts','draftmore','ports','delay','nativetx','nativelang'):
 for d in sorted((o/'ui').glob('browser-'+suffix+'-*')):
  if not (d/'evidence/ui.json').is_file():continue
  bucket='ui'
  if d.name=='browser-delay-sample-378089':
   review=read(dest/'luci-delay-review.json')
   assert review['first_run']==d.name and review['verified_rows']==48 and len(review['verified_repeats'])==2
   assert sha(d/'evidence/ui.json')=='8e724cbef035bc97d9301d5e078eb004f8f9650d80a92d8fdf5bc71d9528a9af'
   assert review['post_release_repaints']==0 and suffix=='delay'
   bucket='ui-delay-repeat'
   d=o/bucket/review['verified_repeats'][0]
  m=machine(d);g=machine(o/bucket/m['router'])
  assert m['overlay_checked']and g['overlay_checked'] and m['result']=='done-0'
  f=d/'evidence/ui.json';j=read(f)
  assert j['ok']and j['cases']
  fw=g['fw'];assert fw in ('ow24','ow25')
  browser.append(dict(firmware=fw,browser=j['browser'],group=suffix,scenarios=len(j['cases']),result=True,router=m['router'],browser_run=d.name,result_sha256=sha(f)))
  for c in j['cases']:
   assert c['ok']and not c.get('failure') and all(not session['app']for session in c['sessions'].values()),(fw,c['name'])
   v=c.get('observed',{})
   if suffix=='delay':
    assert v['recovered'] and not v['repaint'] and v['wrongFor']==0 and v['from']!=v['to']
    assert (v['holdMs']>=6000 and v['warning']) if 'direct' not in c['name']else(v['holdMs']==0 and not v['warning'])
   if suffix=='ports':
    tagname=c['name'].removeprefix('r12-')
    autodetect=tagname in ['first-detected','switch-follow','existing-log']
    port='1081' if tagname=='switch-follow' else '1080' if autodetect else '12345'
    assert str(v['shown'])==str(v['saved'])==port and str(v['auto'])==str(int(autodetect)),(fw,tagname,v)
    if tagname!='unwatched':
     assert v['client']==('passwall2'if tagname.startswith('switch-')else'nikki') and str(v['effective'])==port,(fw,tagname,v)
   if suffix=='fields' and c['name'].startswith('r17-'):
    assert v==[['off',False,True],['all',True,False],['specific',False,False]]
   if suffix in ('drafts','draftmore') and isinstance(v,dict):
    if 'before'in v and 'after'in v:assert v['before']==v['after'],(fw,c['name'])
    if 'trialDebug'in v and v.get('action') in ('apply','stage','direct'):
     assert v['trialDebug']=='1' and v['trialMethod']=='web'
   tests.append(dict(firmware=fw,group=suffix,scenario=c['name'],passed=True,browser_run=d.name))
unique=set((b['group'],b['firmware'])for b in browser)
assert len(vms)==6 and len(arm)==8 and len(browser)==14 and len(browser)==len(unique)
assert len(tests)==138 and sum(t['group']=='nativelang' for t in tests)==32
assert sum(t['group']=='nativetx' for t in tests)==6
print('firmware',len(vms),'ARM package boots',len(arm),'browser scenarios',len(tests))
(dest/'platforms.json').write_text(json.dumps(dict(firmware=vms,components=components),indent=1)+'\n')
table('arm',arm);table('browsers',browser);table('luci',tests)
