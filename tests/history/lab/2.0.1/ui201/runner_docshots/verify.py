if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,re,sys
assert P.cwd().name=='2.0.1'
def report(code):
 assert re.fullmatch('docshots-[0-9]{2}',code)
 d=json.loads(P('docshots/'+code+'.json').read_text())
 r=P(d['run'])
 meta=json.loads((r/'case.json').read_text())
 assert meta['result']=='executed'and meta['code']==code
 assert meta.get('ephemeral_login',False)==(code!='docshots-01')and not (P('staging')/r.name.rsplit('-',1)[1]).exists()
 assert not any('lab-login' in str(p)for p in r.rglob('*'))and'lab-login'not in meta['kit']
 assert all(meta[vm]['exit']==0 for vm in ['browser','ow25'])
 assert "DISTRIB_RELEASE='25.12.6'"in(r/'ow25/base.txt').read_text()
 pkgs=(r/'ow25/evidence/packages-after').read_text().splitlines()
 manifest=[s.split()[0]for s in pkgs if re.match('^(luci-(app-(passwall|proxy-guard)|base|theme-bootstrap|i18n-)|xray-core)',s)]
 assert manifest==json.loads(P('docshots/menu.json').read_text())['runs']['b801fe8f']['packages']
 alljs=[json.loads(p)for p in P(d['events']).read_text().splitlines()]
 tagged={r['id']:r['value'] for r in alljs}
 assert not any(r.get('result')=='review' for r in alljs)
 indexes=[i for i,e in enumerate(alljs)if e['id'].startswith('ready.')]
 assert len(indexes)==5 and all(all(z['observation']['conditions'].values())for z in d['images'].values())
 lang={}
 for i,j in zip([-1]+indexes[:-1],indexes):
  phase=alljs[i+1:j+1]
  locale=phase[-1]['id'].split('.')[-1]
  assert all(not e['value']for e in phase if e['id'].startswith('ready.'))
  ui=next(i for i,r in enumerate(phase)if r['id'].startswith('land-'))
  events=[(r['id'],r['value'],r.get('detail'))for r in phase[:ui]if r['id']in['http','js-error','driver-error']]
  assert all(e['id']not in['http','js-error','driver-error']for e in phase[ui:])
  assert all(e[0]=='http'and e[1]==403 or e[0]=='js-error'and e[1]=='login-uci-denied'for e in events)
  lang[locale]=events
 assert not any(e['id'] in ['http','js-error','driver-error']for e in alljs[j+1:])
 print(code,manifest,lang)
 return {'run':str(r),'case':code,'time':[meta['started'],meta['finished']],'temporary_login':meta.get('ephemeral_login',False),'staging_removed':True,'versions':tagged['versions'],'packages':manifest,'before':lang,'after':[],'decisions':'ok','vm_exit':{'ow25':meta['ow25']['exit'],'browser':meta['browser']['exit']}}
out={name:report(name)for name in sys.argv[1:]}
assert out
if len(out)>1:P('docshots/evidence.json').write_text(json.dumps(out,ensure_ascii=False,indent=1)+'\n')
