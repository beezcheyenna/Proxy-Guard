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
checks=read(o/'package-check.json');vms={};components={};arm=[];browser=[];tests=[];first=[]
for suffix in ('fields','drafts','draftmore','ports','delay','nativetx','nativelang'):
 for d in sorted((o/'ui-cross').glob('browser-'+suffix+'-*')):
  dormant=read(d/'manifest.json')
  if not dormant.get('stopped'):continue
  router=o/'ui-cross'/dormant['router'];initial=read(router/'manifest.json')
  if not initial.get('stopped'):continue
  fw=initial['fw']
  if not dormant.get('ok'):
   assert initial['status']==0 and initial['powered_off'] and initial['overlay_checked']
   f=d/'evidence/ui.json'
   if fw.startswith('im') and suffix=='nativetx' and not initial.get('settled_network'):
    raw=read(f)
    assert not raw['ok'] and len(raw['cases'])==3
    assert all(not case['ok'] and 'configured_offload' in str(case) for case in raw['cases'])
    kind='guard correctly rejected preconfigured flow offloading'
   elif fw.startswith('is') and not initial.get('settled_network') and not f.exists():
    f=router/'prepare.log'
    assert 'Command failed: Not found' in f.read_text() and 'LAB-OK' in f.read_text()
    kind='fixture preparation did not find a required service at initial boot'
   elif suffix=='fields' and d.name.split('T')[-1][:6] in ('022740','023303','023833','024749'):
    u=read(f);assert not u['ok'] and len(u['cases'])==16
    missed={c['name']:c['failure']for c in u['cases']if not c['ok']}
    assert '关闭窗口' in missed.pop('r17-zh-cn')
    if fw.startswith('im'):
     assert not missed
     kind='the vendor translates the dialog button as 关闭'
    else:
     assert fw in ('is24','is25')
     for t in ('valid','legacy'):
      assert "'invalid' !== 'trial'" in missed.pop('r14-'+t)
     assert set(missed)==set('r11-missing r11-explicit r11-staged r11-clock r13-10 r13-11 r13-00 r13-01 r14-empty'.split())
     assert all(msg.startswith('Error: timeout: modal gone')for msg in missed.values())
     kind='the theme retains an invisible dialog, displays its own global warning and translates the dialog button as 关闭'
    assert not any(y['app']for c in u['cases']for y in c['sessions'].values())
   elif fw=='is24' and suffix=='drafts' and d.name=='browser-drafts-sample-e3ba6b':
    u=read(f);assert not u['ok'] and len(u['cases'])==13
    failed=[c for c in u['cases']if not c['ok']]
    assert {c['name'][4:] for c in failed}==set('raw-commit raw-cancel raw-clean raw-staged form-commit form-cancel form-staged'.split())
    for c in failed:
     assert c['failure'].startswith('Error: timeout: foreign modal removed')
     assert c['foreign']['confirmDisabled'] and c['foreign']['cancelDisabled'] and c['foreign']['owned'] is False
     assert c['outcome']['phase']==('rolled_back'if c['name'].endswith('cancel')else 'confirmed')
     assert all(not s['app']for s in c['sessions'].values())
    kind='foreign transaction reached the correct final state. Hidden dialog remained in the vendor theme DOM'
   elif suffix=='draftmore' and d.name in ('browser-draftmore-sample-93066e','browser-draftmore-sample-bd17ba'):
    assert fw.startswith('is')
    u=read(f);assert len(u['cases'])==5 and not u['ok']
    failed=[c for c in u['cases'] if not c['ok']]
    assert [c['name']for c in failed]==['r15-cross-confirm','r15-cross-cancel']
    for c in failed:
     assert c['failure'].startswith('Error: timeout: modal no longer shown or accepting clicks')
     assert c['foreign']['cancel'] and c['foreign']['confirm'] and c['unsaved']=='12345'
     assert c['outcome']['phase']==('rolled_back'if c['name'].endswith('cancel')else 'confirmed')
     assert (f.parent/(c['name']+'-failure-A.png')).stat().st_size>500
     assert not any(v['app']for v in c['sessions'].values())
    kind='the settings wizard with the pending edit resumed after the other transaction ended. The fixture expected no dialog at all'
   elif suffix=='ports' and fw=='im24' and d.name=='browser-ports-sample-644e24':
    u=read(f)
    assert len(u['cases'])==10
    failed=[c for c in u['cases'] if not c['ok']]
    assert len(failed)==1 and failed[0]['name']=='r12-switch-custom'
    c=failed[0]
    assert c['failure']=='Error: RPC proxy_guard/setup_info failed 5' and c['states'][-1]['phase']=='rollback_pending'
    assert not any(x['app']for x in c['sessions'].values())
    kind='one setup_info RPC returned code 5 during rollback. The same firmware and unmodified browser test passed on retry. Trigger undetermined'
   else:
    raise AssertionError(('unresolved',fw,suffix,d.name))
   first.append(dict(firmware=fw,group=suffix,reason=kind,router=router.name,attempt=d.name,evidence_sha256=sha(f)))
   continue
  if initial.get('settled_network'):
   assert 'NETWORK-READY' in (router/'before-network.log').read_text()
   if suffix!='nativelang':
    assert 'OVERLAY-READY' in (router/'test-options.log').read_text() and initial['offload_in_overlay']==False
  m=machine(d);g=machine(o/'ui-cross'/m['router'])
  assert m['overlay_checked']and g['overlay_checked'] and m['result']=='done-0'
  f=d/'evidence/ui.json';j=read(f)
  assert j['ok']and j['cases']
  fw=g['fw'];assert fw in ('im24','im25','is24','is25')
  browser.append(dict(firmware=fw,browser=j['browser'],group=suffix,scenarios=len(j['cases']),result=True,controlled_offload=(g.get('offload_in_overlay') is False),router=m['router'],browser_run=d.name,result_sha256=sha(f)))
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
   for item in c.get('dismissals',[]):
    if suffix=='draftmore' and c['name'].startswith('r15-cross-') and fw.startswith('is') and 'openWizard' in item:
     assert item['openWizard'] and item['fieldAccessible'] and not item['painted'] and not item['intercepts']
    else:assert not any(item[p]for p in ('modal','painted','intercepts','overlay'))
   if suffix=='draftmore' and c['name'].startswith('r15-cross-'):
    assert v['before']==v['after']=='12345' and v['stayedInWizard']
    if v['action'] in ('confirm','cancel'):
     assert c['foreign']['cancel'] and c['foreign']['confirm'] and v['otherChange']==('74' if v['action']=='confirm' else '64')
     if fw.startswith('is'):assert len(c['dismissals'])==2 and sum(bool(i.get('fieldAccessible')) for i in c['dismissals'])==1 and sum(bool(i.get('underlyingAction')) for i in c['dismissals'])==1
   if fw.startswith('is') and suffix=='drafts' and c.get('foreign'):
    assert c['dismissals'] and c['foreign']['confirmDisabled'] and c['foreign']['cancelDisabled'] and c['foreign']['owned'] is False
   tests.append(dict(firmware=fw,group=suffix,scenario=c['name'],passed=True,browser_run=d.name))
print('cross UI',len(browser),len(tests),'initial controls',len(first))
if not os.environ.get('INTERIM'):
 assert len(browser)==28 and len(tests)==276 and len(first)==0
 assert {(r['firmware'],r['group'])for r in browser}=={(fw,group)for fw in ('im24','im25','is24','is25')for group in ('nativetx','nativelang','fields','drafts','draftmore','delay','ports')}
 for row in first:row['verified_by']=next(r['browser_run']for r in browser if r['firmware']==row['firmware']and r['group']==row['group'])
 if first:table('luci-initial',first)
if browser:
 table('browsers-cross',browser);table('luci-cross',tests)
