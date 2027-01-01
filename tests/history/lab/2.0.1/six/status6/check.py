if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,sys,re,datetime
folder=P('status6')
read=lambda p:json.loads(p.read_text())
rows=lambda p:[json.loads(x)for x in p.read_text().splitlines()]
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
case='six-status-'+(sys.argv[1]if len(sys.argv)>1 else 'a')
f,=[p for p in P('runs').glob('*/case.json')if read(p)['code']==case]
m=read(f)
assert m['result']=='executed'and m['scenario']=='ui-current'
assert m['browser']['exit']==m['ow25']['exit']==0
u=f.parent/'browser/evidence';v=f.parent/'ow25/evidence'
for name,h in m['kit'].items():
 if name.startswith(('guest/','ui/')):assert sha(P(m['script'])/name)==h,name
expected=read(P('checks/r2.json'))['items']
pkg=next(n for n in expected if n.endswith('.apk'))
assert m['kit'][pkg]==sha(P('candidate')/pkg)==expected[pkg]
e=rows(u/'ui.jsonl')
assert e[-1]['id']=='complete' and e[-1]['value'] is True
events={r['id']:r['value'] for r in e}
mismatches=[r for r in e if r.get('result')=='review']
print('Browser',sum(r.get('result')=='match'for r in e),'matched',len(mismatches),'not matched',mismatches)
report=[r for r in e if r['id']in('http','js-error','driver-error')]
print('Environment',[(r['id'],str(r['value'])[:68])for r in report])
d={row['stage']:row for row in rows(v/'observations.jsonl')}
exitLogs=d['retry']['events']
observed=[r['message']for r in exitLogs if 'IPv4'in r['message']]
print('Guest',observed)
print('Exit changes',[(r['t'],r['value'])for r in e if r['id']=='seen.exit'])
assert d['initial']['exit_check']['outcome']=='match'
assert any('不符'in text for text in observed)
assert events['exit.retry']=='等待校验代理出口 IPv4'
assert events['exit.recovered'] and events['exit.neverFirst']==0
w=rows(v/'window.jsonl')[0]
assert w['finish']-w['start']==60
sched=w['settings']
tokens=[sched['schedule_start'],sched['schedule_end'],'UTC'+sched['schedule_utc_offset']]
assert events['fa.sameOrder']==tokens[0]+'–'+tokens[1]+' ('+tokens[2]+')'
assert len(events['fa.logLine'])>=1
for scope in ('panel','log'):
 g=events['fa.'+scope+'.geometry']
 print(scope,g)
 assert [x['token']for x in g['rects']]==tokens
 assert g['isolated'] and g['order']
assert not mismatches
for name in ['exit-first-match','exit-retry','exit-events','exit-match-after','fa-panel','fa-logs']:
 assert (u/(name+'.png')).read_bytes().startswith(b'\x89PNG')
res={'case':str(f),'browser':str(u),'router':str(v),'apk':pkg,'sha256':expected[pkg],'checks':sum(r.get('result')=='match'for r in e),'environment':report,
 'exit_text':events['exit.retry'],'prior_heartbeat_events':exitLogs,'clock':w,'fa_panel':events['fa.panel.geometry'],'fa_log':events['fa.log.geometry']}
(folder/'result.json').write_text(json.dumps(res,indent=1,ensure_ascii=False)+'\n')
