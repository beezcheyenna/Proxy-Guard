"""Check the live-install evidence independently of the functional assertions."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,hashlib,json,re,sys,collections
from pathlib import Path as P
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return [json.loads(l) for l in p.read_text().splitlines() if l]
def data(p):return json.loads(P(p).read_text())
plan=data('flows/plan.json');pinned=plan['sha']
assert pinned==sha(P('candidate/SHA256SUMS'))==data('checks/r10.json')['sha']
expected={r['id']:r for r in plan['cases']}
resources=P('src/package/root/www/luci-static/resources')
exp={str(f.relative_to(resources)):hashlib.sha256(f.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r10)')).hexdigest() for f in resources.rglob('*.js')}
assert len(exp)==4
cases=[]
for f in sorted(P('runs').glob('*/case.json')):
 m=data(f)
 if not m.get('code','').startswith('flows-'):continue
 seq=m['code'][6:];k=seq.split('-')[0]
 if m['result']!='executed':
  print(seq,m['result'],m.get('error',''))
  continue
 r=expected[k]
 assert r['args']==[m['fw'],m['client'],m['scenario'],*m['args']]
 for key,val in r['pinned'].items():assert sha(P(r['script'])/key)==val,key
 assert m['runner']==r['pinned']['runner.py']
 for key,val in m['kit'].items():
  if key.startswith(('ui/','guest/')):assert val==r['pinned'][key]
  elif key=='version':assert val==hashlib.sha256(b'10\n').hexdigest()
  else:assert val==sha(P('candidate')/key)==data('checks/r10.json')['items'][key]
 pkg=next(key for key in m['kit'] if key.endswith(('.ipk','.apk')))
 g=f.parent/m['fw'];b=f.parent/'browser/evidence'
 assert 'fresh' in (g/'base.txt').read_text()
 assert 'luci-app-proxy-guard' not in (g/'evidence/packages-before').read_text()
 assert sha(P('candidate')/pkg) in (g/'verify.txt').read_text()
 assert re.search(r'2\.0\.0-r?10(\s|$)',m['installed_line'])
 got=dict((k,h)for h,k in re.findall(r'(?m)^([a-f0-9]{64})  (\S+\.js)$',(g/'resources.txt').read_text()))
 assert got==exp
 assert data(g/'evidence/factory.json')['enabled'] is False and data(g/'evidence/factory.json')['package_release']==10
 for who in (m['fw'],'browser'):
  info=m[who];a=info['command'];dev=[a[i+1] for i,v in enumerate(a) if v=='-netdev']
  assert len(dev)==1 and dev[0].startswith('stream,') and ',addr.type=unix,addr.path='+str(P.cwd())+'/staging/' in dev[0]
  assert a[a.index('-nic')+1]=='none' and '-nodefaults' in a and info['exit']==0
 assert not (P('staging')/f.parent.name.split('-')[-1]).exists()
 ev=read(b/'ui.jsonl');by={e['id']:e.get('value') for e in ev}
 assertions=[e for e in ev if e.get('result')=='review']
 errs=[e for e in ev if e.get('id') in ('js-error','at-error','driver-error')]
 login=[e for e in errs if e.get('detail')=='/cgi-bin/luci/' and 'Access denied' in str(e)]
 logs=(b/'observe-error.log')
 extra=dict(samples=[by.get('state.sample'+str(i))for i in range(1,4)]) if k=='01r' else {}
 if k=='04':
  extra.update(report=next((e['detail']for e in ev if e['id']=='test.report-buttons'),None),diag=by.get('test.applied'))
 if k=='06':extra.update(taps=[(e['id'],e['detail']['prior'],e['value']) for e in ev if e['id'].startswith('edge.') and '.bounds.' not in e['id']])
 target=dict(case=seq,fw=m['fw'],directory=f.parent.name,package=pkg,sha256=m['kit'][pkg],installed_js=got,ui=by.get('build'),complete=by.get('complete'),matches=sum(e.get('result')=='match'for e in ev),review=assertions,js=errs,login=len(login),observe_error_lines=len(logs.read_text().splitlines())if logs.exists()else 0,clicks=len(read(b/'clicks.jsonl')),shots=len(list(b.glob('*.png'))),**extra)
 print(seq,target['ui'],target['complete'],target['matches'],'review',len(assertions),'other errors',len(errs)-len(login),'login',len(login),'observer',target['observe_error_lines'],extra)
 for e in assertions+[e for e in errs if e not in login]:print(' ',str(e)[:220])
 cases.append(target)
P('flows/facts.json').write_text(json.dumps(cases,ensure_ascii=False,indent=2))
if '--final' in sys.argv:
 assert set(expected)<={c['case'].split('-')[0] for c in cases if c['complete'] and c['ui']=='2.0.0 (r10)'}
 print('TOTAL observations',[(k,sum(c[k]for c in cases))for k in ('matches','clicks','shots','login','observe_error_lines')])
