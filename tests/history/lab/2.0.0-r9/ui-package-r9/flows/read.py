"""Read the fresh VM cases. Surface discrepancies, don't claim they are all product failures."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv, hashlib, json, re, collections
from pathlib import Path as P
def load(path):return path.read_text() if path.is_file() else ''
def rows(path):return [json.loads(line) for line in load(path).splitlines() if line.startswith('{')]
def chosen(obj,keys):
 return {k:obj.get(k) for k in keys.split() if k in obj}
def summary(s):
 if not s:return {}
 uci=s.split('{')[0].strip()
 state=json.JSONDecoder().raw_decode(s[s.index('{'):])[0] if '{' in s else {}
 return {'uci':dict(re.findall(r"option (enabled|setup_complete|mode|socks_port|proxy_client|client_auto_ports|check_mode|passwall_watch) '([^']*)'",uci)), 'ubus':chosen(state,'version package_release enabled phase reason check_mode mode enforcement stale firewall_present last_probe_ok last_connectivity_ok')}
def digest(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def get(ca):
 c=json.loads(ca.read_text());case=ca.parent;fw=c['fw'];D=case/fw;B=case/'browser/evidence';G=D/'evidence';src=P('scripts/flows')
 for p in [P('flows/observer-initial'),P('flows/observer-01r'),*sorted(P('flows').glob('kit-*')),src]:
  if p.exists() and digest(p/'runner.py')==c['runner'] and digest(p/'ui/check.cjs')==c['kit']['ui/check.cjs']:break
 else:p=None
 if p is not None:p=P(c['script'])
 before=load(D/'ui-before.txt');after=load(D/'ui-after.txt');timeline=G/'timeline'
 patches=[(x.stem,summary(load(x))) for x in sorted(timeline.glob('*.uci'),key=lambda u:float(u.stem))]
 marks=rows(B/'ui.jsonl');by={m['id']:m.get('value') for m in marks}
 rpc=rows(B/'rpc.jsonl');ct=collections.Counter((m.get('svc','')+'.'+m.get('fn','')) for m in rpc)
 steps=[(m.get('fn'),m.get('rc'),m.get('trial'),m.get('x'),m.get('config'),m.get('input')) for m in rpc if m.get('fn') not in ('status','logs','api_credentials','changes')]
 uniq=[]
 for m in steps:
  a=[m[0],m[1],{k:v for k,v in (m[2]or{}).items() if k not in ('remaining','remaining_ms')},*m[3:]]
  if not uniq or a!=uniq[-1]:uniq.append(a)
 clicks=rows(B/'clicks.jsonl')
 bad=[m for m in clicks if not all(m.get('hits',[]))]
 observers=sorted(x.name for x in B.glob('*.png'))
 metadata=[l for l in load(G/'packages-after').splitlines() if re.match(r'^(luci-(theme-[a-z]+|app-(passwall|proxy-guard)|base)|xray-core)(?: - |-[0-9])',l)]
 return {'id':c['code'],'case':case.name,'kit':str(p),'controlled':bool(p),'result':c['result'],'runner_error':c.get('error'),'vm_exit':[c.get(a,{}).get('exit') for a in (fw,'browser')],'packages':metadata,'firmware':load(D/'base.txt').splitlines()[:8],'theme':load(D/'resources.txt').splitlines()[4:6],'browser':by.get('browser'),'build':by.get('build'),'lang':by.get('land-en-US'),'disks':dict(ipk=c.get('installed_line'),resource=load(D/'resources.txt').splitlines()[:4]),'before':summary(before),'after':summary(after),'service':load(D/'service-end.txt').splitlines()[:1], 'uci_match':None if not after else before.split('{')[0].strip()==after.split('{')[0].strip(),'timeline':patches,'rpc':ct,'transaction':uniq,'review':[m for m in marks if m.get('result')=='review' or m['id'] in ('driver-error','js-error','at-error')],'http': [m for m in marks if m['id']=='http'],'n_marks':len(marks),'matched':sum(m.get('result')=='match' for m in marks),'clicks':len(clicks),'focus':sum(bool(x.get('focus')) for x in clicks),'other_hits':bad,'shots':observers,'values':{k:v for k,v in by.items() if k.startswith(('prior.','edge.','wizard.','toggle.','state.','keep.','pair','test.','raw.','details.','complete','save.','dialog.','apply.','clock.','domain.','action.'))}}
out=[]
for ca in sorted(P('runs').glob('*/case.json')):
 data=json.loads(ca.read_text())
 if not data.get('code','').startswith('flows-') or data['result']!='executed':continue
 s=get(ca);out.append(s)
print(json.dumps([[s['id'],s['case'],s['result'],s['kit'],s['matched'],len(s['review']),s['clicks'],len(s['other_hits']),s['after'],len(s['shots'])]for s in out],ensure_ascii=False,indent=1))
P('flows/index.json').write_text(json.dumps(out,ensure_ascii=False,indent=2))
with P('flows/点击.tsv').open('w') as f:
 writer=csv.writer(f,delimiter='\t')
 writer.writerow(['组','时刻','路径及尺寸','按钮或输入框','点击位置','元素 x,y,w,h','命中中心左右上下','聚焦','禁用'])
 for s in out:
  for m in rows(P('runs')/s['case']/'browser/evidence/clicks.jsonl'):
   writer.writerow([s['id'],m['at'],m['where'],m['key'],m['xy'],m['box'],m['hits'],m['focus'],m.get('disabled')])
