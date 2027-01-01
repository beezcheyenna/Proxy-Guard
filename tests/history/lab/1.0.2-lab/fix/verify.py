if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,os,json,glob,csv
from pathlib import Path as P
base=P('full-retest-102')
s=base/'stability'
u=base/'ui'
result={'type':'isolated source regression tests, successive revisions','checks':{},'ui':{},'network':{},'arm64':{},'source':{}}
def read(f):return json.loads(f.read_text())
def lines(f):return [json.loads(v) for v in f.read_text().splitlines() if v]
def record(title,ok):
 assert ok,title
 result['checks'][title]=True
for name in ['offline','firmware']:
 d=read(P('baseline-'+name+'.json'))
 record(name+':'+str(len(d)),not any(t['rc'] for t in d))
for name,pick in [('r04',['r04']),('r05',['r05']),('fields',['r11','r17']),('formfix',['r13','r14']),('portssplit',['r12']),('portsoriginal',['r14','r12']),('drafts',['r15']),('draftmore',['r15']),('delayburst',['r16'])]:
 f=sorted(u.glob('browser-'+name+'-*/evidence/ui.json'))[-1]
 d=read(f);rows=d.get('cases',d.get('scenarios'))
 for t in rows:
  k=t['name']
  if k[:3] not in pick:continue
  assert t['ok'],k
  v=t.get('observed',{})
  if k.startswith('r12'):assert v['shown']==v['saved']=='12345' and v.get('effective',v.get('actual'))==12345 and v.get('used',v.get('manualTest'))==12345
  if k.startswith('r12-different'):assert v['probe']==v['worker']==(v['valid']=='manual')
  if k.startswith('r13'):
   a,b=v['committed']
   assert v['review']==['Enabled' if flag else 'Disabled' for flag in [a=='1',a==b=='1']]
  if k.startswith('r14'):assert 'undefined' not in v['review'] and (v['review']=='Disabled')==(k in ('r14-original','r14-empty'))
  if k.startswith('r15') and 'before'in v:
   assert v['after']==v['before']
   if v.get('editing') and not v.get('staged'):assert v['dirtyAfter']
   if 'stayedInWizard' in v:assert v['stayedInWizard']
  if k=='r15-wizard-apply':assert (v['trialMethod'],v['trialDebug'])==('web','1')
  if k.startswith('r16'):assert v['warning'] and not v['repaint'] and v['recovered']
  if k.startswith('r17'):assert v==[['off',False,True],['all',True,False],['specific',False,False]]
  result['ui'][k]={'run':f.parts[2],'observations':v}
record('UI distinct cases',len(result['ui'])==51)
for f in sorted(s.glob('ow*142428*/evidence/route.json')):
 d=read(f)
 n=sum(v for r in d['cycles'] for k,v in r['delta'].items() if 'pgwan1' in k)
 forwarded=sum(v for r in d['cycles'] for k,v in r['delta'].items() if 'lo_' in k)
 assert d['done'] and len(d['cycles'])==4 and not n and forwarded
 result['network'][f.parts[2]]={'cycles':4,'direct':n,'via_proxy':forwarded}
record('route configurations and restart groups',len(result['network'])==8)
for fw in ['ow24','ow25']:
 f,=s.glob(fw+'-long-udp-*/evidence/duration.json')
 d=read(f);a=lines(f.with_name('actions.jsonl'))
 elapsed=a[-1]['t']-a[-2]['t']
 record(fw+' UDP 620s',elapsed>=620 and d['final']['enforcement']=='allowing' and all(d['counters']['pgwan1_udp'+v]==0 and d['counters']['lo_udp'+v]>0 for v in ['4','6']))
 result['network'][f.parts[2]]={'seconds':elapsed,**d['counters']}
 f,=s.glob(fw+'-delay*1437*/evidence/roll.json')
 d=read(f);record(fw+' fresh probes',len(d['rounds'])==4 and all(r['marker'] and r['accepted']['hold'] and r['accepted']['pending'] and r['after'] and r['final']['start']>r['accepted']['start'] for r in d['rounds']))
 for kind in ['timeout','hook*','cancel','suites','listener']:
  f=sorted(s.glob(fw+'-'+kind+'-*/manifest.json'))[-1]
  record(f.parts[2],read(f)['ok'])
 f,=s.glob(fw+'-cancel-*/evidence/summary.json');d=read(f)
 record(fw+' restored interrupted trial',d['returned_to_baseline'] and not d['new_trial'])
for f in s.glob('ow*1443*/evidence/samples.jsonl'):
 rows=[v for v in lines(f) if v['profile'].get('dns_mode')=='dnsmasq']
 record(f.parts[2]+' DNS',len(rows)==19 and all(v['services'][kind]['dns'] for v in rows for kind in ['normal','strict']) and all(v['enforcement']=='allowing' for v in rows if v['label'] in ('fork','closed','settled')))
for a in (P(os.environ['E']).parent/'arm/case-full-a3',P('arm/art/case-fixed-full')):
 g=a/'guest';p=next(float(i.split()[0])for i in (g/'passwall-events.log').read_text().splitlines()if '运行完成'in i)
 h=min(l['t'] for l in lines(g/'peer-web.jsonl') if l['name'] in ('www.gstatic.com','connectivity-check.ubuntu.com'))
 req=sum(p<float(r['t'])<h and r['file']=='pw-full-request' for r in csv.DictReader(open(g/'generations.csv')))
 result['arm64'][a.name]={'seconds':h-p,'requests':req,'rules':read(a/'meta.json')['sizes']}
for file in P('src').rglob('*'):
 if file.is_file():result['source'][str(file.relative_to('src'))]=hashlib.sha256(file.read_bytes()).hexdigest()
print('distinct ui cases',len(result['ui']),'checks',len(result['checks']),result['arm64'])
P('verification.json').write_text(json.dumps(result,ensure_ascii=False,indent=1)+'\n')
