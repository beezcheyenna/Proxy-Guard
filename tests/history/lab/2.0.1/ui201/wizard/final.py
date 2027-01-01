if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json, csv, hashlib, re, collections
from pathlib import Path as P
W=P('wizard')
data=json.loads((W/'summary.json').read_text())
def seq(p):
 return list(map(json.loads,p.read_text().splitlines()))
def rows(n):
 return list(csv.DictReader((W/(n+'.tsv')).open(encoding='utf-8-sig'),delimiter='\t'))
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(P('source.sha256'))=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
assert sha(P('candidate/SHA256SUMS'))==P('checks/locked.sha256').read_text().strip()
D={r['code'][7:]:r for r in data}
def ev(r):return {e['id']:e['value']for e in seq(P(r['path'])/'browser/evidence/ui.jsonl')}
def rpc(r):return seq(P(r['path'])/'browser/evidence/rpc.jsonl')
def img(k,n,desc):return '['+desc+'](../'+D[k]['path']+'/browser/evidence/'+n+'.png)'
def file(r,name,desc):return '['+desc+'](../'+r['path']+'/'+name+')'
def fld(k,name,desc):return file(D[k],D[k]['fw']+'/'+name,desc)
for k,r in D.items():
 assert r['done'] and r['result']=='executed' and not r['reviews'],(k,r['reviews'])
 assert not any(e.get('detail')!='/cgi-bin/luci/'for e in r['errors']),(k,r['errors'])
 assert r['active']['version']=='2.0.1' and r['active']['package_release']==2
 v=ev(r)
 if k.startswith(('keep','cancel','close')):
  expected={'keep-a':'user_confirmed','cancel-a':'user_cancelled','close-a':'confirmation_timeout'}[k]
  assert any(t.get('reason')==expected for t in r['trials']),k
  if k!='keep-a':
   assert len(r['revisions'])>=3 and r['revisions'][0]==r['revisions'][-1]
   assert r['active']['enabled']==False and r['active']['enforcement']=='off'
  else:
   assert r['active']['enforcement']=='allowing' and r['settings']['mode']=='guard' and r['settings']['socks_port']=='1070'
   assert v['changed.only.form']['value']=='12070' and v['changed.only.form']['mode']=='monitor'
   assert v['changed.only.form']['state'].get('draft')
 if k=='locale-a':
  assert len(r['revisions'])==1
  assert not [row for row in rpc(r)if row['fn'] in ('apply','set','commit','confirm','setup_confirm','delete','add')]
  for code in ['ru','en']:
   assert v[code+'.plan.new-session'] is False
   for mode in ['monitor','disabled']:assert v[code+'-plan-'+mode+'.claims-saved']==True
 if k=='failure-a':
  assert v['enable.instruction'] and v['enable.code']=='setup_preflight_failed'
  assert v['enable.result'][0]==[False,'guard','11070'] and v['enable.refresh'][0]==v['enable.result'][0]
  assert r['active']['enforcement']=='off'and r['active']['mode']=='monitor'
  assert r['active']['schedule']['start']=='23:00:00' and r['active']['schedule']['finish']=='01:00:00'
  assert r['active']['schedule']['utc_offset']=='+05:45' and v['plan.edited-vs-disk'][0][2]=='22:00:00'
  assert v['plan.active-still-original'] and r['settings']['socks_port']=='12070'
z=rows('向导译文逐项')
assert z and all(x['命中']=='是'for x in z)
total=sum(r['assertions']for r in data)
clicks=sum(r['clicks']for r in data)
shots=sum(r['screens']for r in data)
dialogs=sum(r['dialogs']for r in data)
alert=collections.Counter(e['id']for r in data for e in r['errors'])
langs=collections.Counter(row['语言']for row in z)
print('aggregates',len(data),total,clicks,shots,dialogs,len(z),langs,alert)
for pic in rows('截图'):
 path=P(pic['相对路径']);assert sha(path)==pic['SHA256'],path
for n in ('配置过程','断言','截图','对话框','向导译文逐项'):
 assert not re.search(r'\b[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}\b',(W/(n+'.tsv')).read_text())
print('test record check complete')

