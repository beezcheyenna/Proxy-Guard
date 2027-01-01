if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
prev=P('../2.0.1')
from pathlib import Path as P
import sys,hashlib,json,struct,re,collections
def jsonf(f):
 return json.loads(f.read_text())
def records(f):
 return [json.loads(s) for s in f.read_text().splitlines() if s.strip()]
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
code=sys.argv[1]
assert re.fullmatch('docshots-midnight',code)
assert P.cwd().name=='doc8'
runs=[f.parent for f in P('runs').glob('*/case.json') if jsonf(f)['code']==code]
assert len(runs)==1,runs
run=runs[0]
meta=jsonf(run/'case.json')
print(run,meta['result'])
assert meta['result']=='executed'
assert meta['ow25']['exit']==0 and meta['browser']['exit']==0
script=P(meta['script'])
assert sha(script/'runner.py')==meta['runner']
for k,h in meta['kit'].items():
 if k.startswith(('guest/','ui/')): assert sha(script/k)==h,k
manifest=jsonf(P('checks/r2.json'))
assert sha(P('candidate/SHA256SUMS'))==manifest['sha']==P('checks/locked.sha256').read_text().strip()
apk=next(k for k in meta['kit'] if k.endswith('.apk'))
digest=sha(P('candidate')/apk)
assert digest==manifest['items'][apk]==meta['kit'][apk]
fw=run/'ow25'
assert digest in (fw/'verify.txt').read_text() and '2.0.1-r2' in (fw/'verify.txt').read_text()
resources=(fw/'resources.txt').read_text()
root=P('src/package/root')
prod=[*root.glob('www/luci-static/resources/**/*.js'),*root.glob('usr/lib/lua/luci/i18n/proxy-guard.*.lmo'),root/'usr/lib/proxy-guard/fast-watch.uc']
prod_hashes={str(p.relative_to(root)):hashlib.sha256(p.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest()for p in prod}
assert len(prod_hashes)==10 and all(v in resources for v in prod_hashes.values())
a,b=[(fw/('ui-'+t+'.txt')).read_text().splitlines()[0].split()[0] for t in ['before','after']]
assert a==b and re.fullmatch('[0-9a-f]{64}',a)
stamps={s.split()[-1] for s in (fw/'evidence/docshots.uci-stamps').read_text().splitlines() if s.strip()}
assert stamps=={a}
snapshots=records(fw/'evidence/docshots.state')
assert snapshots
print('status',len(snapshots),collections.Counter((x.get('mode'),x.get('enforcement'),x.get('phase'),x.get('check_mode')) for x in snapshots))
assert all(s['enforcement']=='allowing' and s['enabled'] and s['mode']=='guard' and s['check_mode']=='web' and not s['stale'] and s['version']=='2.0.1' and s['package_release']==2 for s in snapshots)
event=run/'browser/evidence/ui.jsonl'
events=records(event)
print('reviews',[(e['id'],e.get('value'))for e in events if e.get('result')=='review'])
pics={}
for e in events:
 if not e['id'].startswith('capture.'):continue
 l=e['id'].split('.')[1]
 datum=e['value'];print(l,datum['conditions'],datum['data']['menu'])
 print('missing labels',[n for n,v in datum['data']['labels'].items()if not v])
 assert datum['data']['safe']
 f=event.parent/('overview-'+l+'.png')
 if f.is_file():
  shape=struct.unpack('>II',f.read_bytes()[16:24])
  print('shape',shape,'measured',datum['data']['view'])
  assert shape[0]==1240 and shape[1]>940
  pics[l]={'path':str(f),'sha256':sha(f),'dimensions':shape,'observation':datum}
summary={'case':code,'source':sha(P('source.sha256')),'manifest':manifest['sha'],'runner':meta['runner'],'script':str(script),'package':apk,'digest':digest,'uci_unchanged':a==b,'run':str(run),'status_samples':len(snapshots),'all_allowing':True,'resources':prod_hashes,'state_file':str(fw/'evidence/docshots.state'),'events':str(event),'images':pics,'observer_events':{k:sum(e['id']==k for e in events)for k in ['http','js-error','driver-error']}}
P('docshots/'+code+'.json').write_text(json.dumps(summary,ensure_ascii=False,indent=1)+'\n')
done,=[i for i,e in enumerate(events) if e['id']=='complete']
assert len(pics)==5 and events[done]['value'] is True and events[done]['result']=='match'
assert all(e['id'].startswith('state.') and e['value']['phase']=='healthy' and e['value']['enforcement']=='allowing' for e in events[done+1:])
print('all photos complete')

