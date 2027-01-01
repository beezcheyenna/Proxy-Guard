"""Sanity checks for the report, inputs, primary findings and evidence inventory."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from catalog import *
from verify_isolation import verify
from certify import certify
from collections import defaultdict
from html.parser import HTMLParser
import sys,stat
from urllib.parse import unquote
def safefile(path):
 p=P(path)
 assert p.is_file()and p.resolve().is_relative_to(root),p
 return p
def confirm_claims(cases):
 get=lambda g,i:id2run(cases,g,i)
 def pv(x):return {z['id']:z['value']for z in browser(x)}
 def checker(x):return {z['key']:z['seen']for z in evidence(x,'checks')}
 main=get('pw-ping',0)
 q=json.loads((out/'passwall.json').read_text());idx={z['key']:z for z in q}
 a=idx['pw-ping/000']
 assert a['config_changed']==0 and len(a['config_baseline'])==2
 for t in ('wan4','wan6'):
  assert a[t]['miss']==140 and a[t]['sample']==152 and len(a[t]['episodes'])==12
  assert len([h for h in a[t]['episodes'] if h['first_next_success']is not None])==11
 for t in ('gateway4','gateway6'):assert a[t]['miss']==0 and a[t]['sample']==154
 assert a['http']=={'hb.pghb.app 200':49}and a['no_rx']==82 and a['groups']==98
 assert not any(z['step']in ['fixture:response','node.requested','fw4-reload','stop-client'] for z in evidence(main,'milestones'))
 assert next(z['state'] for z in evidence(main,'snapshots')if z['key']=='stable-entry')['exit_check']['enabled']==False
 assert idx['pw-ping/002']['http']=={'one.test 204':25,'two.test 204':25}
 for t in ('wan4','wan6'):
  assert idx['pw-ping/002'][t]['miss']==102 and idx['pw-ping/002'][t]['sample']==153
  assert idx['pw-waves/000'][t]['miss']==74 and idx['pw-waves/000'][t]['sample']==131
  assert idx['pw-waves/001'][t]['miss']==0 and idx['pw-waves/001'][t]['sample']==132
  assert idx['pw-waves/002'][t]['miss']==0
 assert idx['pw-waves/001']['visits']==idx['pw-waves/002']['visits']=={'204':44}
 assert idx['pw-waves/000']['http']=={'hb.pghb.app 200':41}
 assert sum(v['entry'].get('message')=='PassWall generation changed'for v in evidence(get('pw-waves',0),'product-events'))==2
 assert idx['pw-stock/001']['wan4']['miss']==73 and idx['pw-stock/001']['wan4']['sample']==134
 for t in ('wan4','wan6'):
  assert idx['pw-setting/001'][t]['miss']==67 and idx['pw-setting/001'][t]['sample']==130
  assert idx['pw-setting/000'][t]['miss']==0 and idx['pw-setting/000'][t]['sample']==(131 if t=='wan4'else 132)
  assert idx['pw-stock/002'][t]['miss']==68 and idx['pw-stock/002'][t]['sample']==131
  assert idx['pw-live2/000'][t]['miss']==146 and idx['pw-live2/000'][t]['sample']==156
 for t in ('gateway4','gateway6'):
  for n in ('pw-setting/000','pw-setting/001','pw-stock/002','pw-live2/000','pw-reference/000'):
   assert idx[n][t]['miss']==0,(n,t)
 assert idx['pw-setting/000']['visits']=={'204':43} and idx['pw-setting/000']['revisions']==0
 assert idx['pw-setting/000']['steady_client_changes']=={'psw_black':86}
 assert idx['pw-native/003']['no_rx']==89 and idx['pw-native/003']['groups']==103
 assert idx['pw-native/002']['no_rx']==80 and idx['pw-native/002']['groups']==106
 assert len(idx['pw-live/000']['ui_busy'])==50 and len(idx['pw-live/000']['ui_wait'])==77
 base=idx['pw-reference/000']
 assert base['http']=={'hb.pghb.app 200':42} and base['config_changed']==0
 for t,num in [('wan4',131),('wan6',130)]:assert base[t]['miss']==69 and base[t]['sample']==num
 windows=[r for r in obj(out/'passwall-windows.json') if r['case']=='pw-reference/000']
 assert [(w['wan4']['miss'],w['wan4']['sample'])for w in windows]==[(0,13),(30,33),(2,23),(33,36),(2,24)]
 for w in windows[2::2]:
  results=[v['ok'] for v in evidence(get('pw-reference',0),'ping') if v['target']=='wan4' and w['from']<=v['start']and v['t']<=w['to']]
  assert not any(results[:2]) and all(results[2:])
 rep=idx['pw-live2/000']
 assert rep['http']=={'hb.pghb.app 200':48}and rep['no_rx']==89 and rep['groups']==100
 assert rep['board']=={'已允许联网':54,'外网已阻断':148}
 data=pv(get('pw-live2',0))
 assert '防火墙正忙'in data['visible.11']and '等待防火墙规则核验'in data['visible.11']
 # board() uses snap(n++). panel labels start at 0, visible labels and file names at 1.
 for group in ('pw-live','pw-live2'):
  x=get(group,0);v=pv(x);path=row(x)[2]
  for k,s in v.items():
   if not k.startswith('visible.'):continue
   j=int(k[8:]);assert v['panel.'+str(j-1)][0]==s.splitlines()[0],(group,k)
  for pn in path.glob('panel*.png'):
   n=pn.stem[5:];assert 'visible.'+n in v and 'latest-events.'+n in v
 assert data['visible.39'].startswith('已允许联网') and data['visible.40'].startswith('外网已阻断')
 assert data['panel.38'][0]=='已允许联网'and data['panel.39'][0]=='外网已阻断'
 xm=pv(get('pw-live',0))
 assert '防火墙正忙，正在重试更新许可'in xm['visible.17']and '外网已阻断'in xm['visible.17']
 for i in range(4):
  v=pv(get('ui-inactive',i));assert v['inactive.control']==False and v['attempt.trial']==False and v['control.trial']==True
 for k,n,l,m in [('screen-live',0,11,0),('screenshots2',0,13,46),('screenshots2',1,16,48)]:
  p,r,b=row(get(k,n));res=panel(r,b)
  assert len(res['blank_during_block'])==l and res['rpc_failure_in_wait']==m
 for j,port in enumerate(['socks_port','udp_port']):
  x=get('ui-confirm',j);p,d,b=row(x)
  assert re.search(r"option "+port+r"\s+'0'",(p/x['fw']/'ui-after.txt').read_text())
  assert (b/'enabled_attempt.png').is_file()
 for j in range(2):
  x=get('ui-confirm',6+j)
  assert set(x['deviations'])=={'validate.socks_port.0','validate.udp_port.0'}
 assert len([x for x in cases if x['profile']=='repaired' and x['outcome']=='executed'])==2
def program_match(cases):
 count=full=0
 for x in cases:
  if x['outcome']!='executed':continue
  data=obj(row(x)[0]/'case.json')
  frozen=P('records')/x['group']/'program'
  if not frozen.exists():continue
  assert digest(frozen/'runner.py')==data['runner'],key(x)
  count+=1
  for file,sha in data['kit'].items():
   if not file.startswith(('guest/','ui/')):continue
   assert digest(frozen/file)==sha,(key(x),file)
   full+=1
 return [count,full]
def check(ready=False,web=False):
 cases=obj(out/'runs.json')
 assert all(x['outcome']!='executed'or x['checked_package'] for x in cases)
 if ready:
  assert not [key(x) for x in cases if x['outcome']=='in-progress'or '须单列'in x['note']]
  assert {x['run'] for x in cases}=={v['run'] for v in collect()}
  assert not [p for p in P('staging').iterdir()if p.is_dir()]
  for f in P('records').glob('*/program'):
   plan=obj(f.parent/'plan.json')
   rs=lines(f.parent/'receipts.jsonl')
   assert sorted([z['task']for z in rs])==sorted(plan),f
 iso=verify()
 if ready:assert all(z[-1]==0 for z in iso)
 ar=obj(out/'arm.json')
 assert len({(r['version'],r['chip'])for r in ar if r['success']})==8
 summary=certify()
 checked=program_match(cases)
 nlinks=0
 for data in ['REPORT.zh-CN.md','BUGS.zh-CN.md']:
  m=P(data).read_text()
  assert '确认 3 项'not in m and '待核对'not in m
  if ready:assert '未收尾'not in m and '执行中' not in m
  assert not re.search(r'(?:vless|trojan|vmess|ss)://|BEGIN (?:RSA |EC )?PRIVATE|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',m,re.I)
  for file in re.findall(r'\]\(([^)\n]+)\)',m):
   safefile(unquote(file));nlinks+=1
  if data.startswith('BUGS'):assert len(re.findall(r'^## (?:UI|PW)-',m,re.M))==4
 print('links',nlinks,'matrix',summary['combinations'],'arm',sum(x['success']for x in ar),'qemu',len(iso),'frozen runs/guest files',checked)
 for f in out.glob('*.csv'):
  with f.open(encoding='utf-8-sig',newline='') as s:
   rows=csv.reader(s);size=len(next(rows))
   for j,r in enumerate(rows):assert len(r)==size,(f,j)
 if web:
  html=digest(P('REPORT.zh-CN.html'));matches=[p for p in P('report-validation').glob('*/case.json') if obj(p).get('html_digest')==html and obj(p).get('result')=='executed']
  assert matches
  proof=lines(matches[-1].parent/'browser/evidence/proof.jsonl')
  assert sorted(t['width'] for t in proof)==[320,390,790,1360]
  for r in proof:
   t=r['info']
   assert not r['errors'] and not t['over'] and not t['wrong']and not t['broken'] and t['w']==t['expanded']==r['width']and t['imgs']==7 and len(t['charts'])>=2
  dump(out/'html-validation.json',dict(sha256=html,run=matches[-1].parent.name,views=proof))
 confirm_claims(cases)
 print('claim checks passed')
if __name__=='__main__':check('--ready'in sys.argv,'--web'in sys.argv)
