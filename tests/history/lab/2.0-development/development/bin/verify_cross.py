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
for suffix in ('fields','drafts','draftmore','ports','delay','nativetx','nativelang'):
 for d in sorted((o/'ui-cross').glob('browser-'+suffix+'-*')):
  if not (d/'evidence/ui.json').is_file():continue
  m=machine(d);g=machine(o/'ui-cross'/m['router'])
  assert m['overlay_checked']and g['overlay_checked'] and m['result']=='done-0'
  f=d/'evidence/ui.json';j=read(f)
  assert j['ok']and j['cases']
  fw=g['fw'];assert fw in ('im24','im25','is24','is25')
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
print('cross UI',len(browser),len(tests))
if browser:
 table('browsers-cross',browser);table('luci-cross',tests)
