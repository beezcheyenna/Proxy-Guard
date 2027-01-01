if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,json,subprocess as sp,tempfile,copy
def plan(method,f,legacy=False):
 return json.loads(sp.check_output(['ucode','render.uc',method,str(f),'old'if legacy else'new']))
def comparable(x):
 x=copy.deepcopy(x);skips=0
 for row in x['rules']['split4']:
  expr=row['expr']
  lo={'match':{'op':'==','left':{'meta':{'key':'iif'}},'right':'lo'}}
  tcp53={'match':{'op':'==','left':{'payload':{'protocol':'tcp','field':'dport'}},'right':53}}
  if lo in expr and tcp53 in expr and expr[-1]=={'drop':None}:
   for part in list(expr):
    m=part.get('match',{})
    if m.get('op')!='!=' or m.get('left')!={'payload':{'protocol':'ip','field':'daddr'}}:continue
    if x['sets'][m['right'][1:]]['name']!='psw_lan':continue
    expr.remove(part);skips+=1
 return x,skips
total=0; note=0
for b in [P(os.environ['INITIAL'])/'vm/runs',P('pw27/runs')]:
 for e in sorted(b.glob('*/*/evidence')):
  if not (e/'switch-off-json.json').exists():continue
  m=e.parts[-3].split('-')[4]
  f=e/'switch-off-json.json'
  ref=plan(m,f,True)
  assert plan(m,f)==ref,(e,'ordinary policy mismatch')
  for key in ['on-restart','switch-on','on-fw4','pre-enabled','on-start','sink-restore']:
   enabled=e/(key+'-json.json')
   if not enabled.exists():continue
   p=plan(m,enabled)
   doc=json.loads(enabled.read_text()); rows=doc['nftables'];targets={}
   for row in rows:
    r=row.get('rule',{})
    if r.get('chain','').startswith('PSW_SINK_'):
     assert r['chain'] not in targets
     targets[r['chain']]=r['expr'][-1]
   count=0
   for row in rows:
    r=row.get('rule',{})
    if r.get('chain','') not in ('PSW_MANGLE','PSW_MANGLE_V6','PSW_NAT','PSW_DNS'):continue
    name=r['expr'][-1].get('jump',{}).get('target','')
    if name in targets:
     action=targets[name]
     assert set(action) in ({'redirect'},{'tproxy'})
     r['expr'][-1]=action; count+=1
   assert count
   with tempfile.NamedTemporaryFile(dir='tmp',mode='w') as tf:
    json.dump(doc,tf);tf.flush()
    assert p==plan(m,tf.name,True),(enabled,'parent selectors or action changed')
   identical=p==ref
   if not identical:
    norm,num=comparable(p)
    assert norm==ref and num==1,(e,key,'unexplained cross-run difference')
    note+=1
   total+=1
   print(e.parts[-3][-8:],m,key,'equivalent to inline',count,'same as switch off' if identical else 'extra stock lo tcp53 LAN selector')
print('PASS',total,'pairs',note,'stock loopback differences')

