if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,csv,collections,re
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
def table(n,v):
 with (d/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as h:
  c=csv.DictWriter(h,list(v[0]));c.writeheader();c.writerows(v)
def passed(name,location=o,count=None):
 l=read(location/'campaigns'/name/'progress.json')
 if count:assert len(l)==count
 for r in l:
  if r['state']!='passed':continue
  a=location/'runs'/r['ref'];m=read(a/'manifest.json')
  assert m['kvm']['enabled'] and m['powered_off'] and m['stopped'] and m['status']==0 and m['ok'] and not any(m.get(k)for k in ['error','capture_error','export_error'])
  yield r,m,a/'evidence'
dns=[];ab=[];trips=[]
for location,name,n in [(P(os.environ['PRIOR'])/'artifacts/v9','dnsTrials',1),(o,'dnsCounters',2)]:
 for r,m,e in list(passed(name,location))[:n]:
  f=e/'test.log';s=f.read_text();result=json.loads(next(l for l in s.splitlines() if 'rechecked' in l and '13500' in l))
  rep,err=map(int,re.search('dns replies ([0-9]+) errors ([0-9]+)',s).groups())
  assert result['issues']==result['rechecked'] and not err and rep>100
  if location==o:assert result['issues']==result['saved'] and m['tester_sha256']==sha(w/'opt/proto/observe_dns12.py')
  ab.append(dict(firmware=m['fw'],build=location.name,test=name,job=r['index'],run=m['id'],log_sha256=sha(f),samples=result['count'],first_incomplete=result['issues'],confirmed_intact=result['rechecked'],incorrect_after_check=result['issues']-result.get('saved',0),dns_replies=rep,dns_errors=err))
assert len(ab)==3 and ab[0]['first_incomplete']>0 and any(t['first_incomplete'] for t in ab[1:])
for r,m,e in passed('pressure',o,6):
 f=e/'listener-stress.json';v=read(f)
 assert v['count']>=2000 and v['replies']>=10 and v['batches']>=100 and not v['failures'] and not v['errors']
 dns.append(dict(firmware=m['fw'],run=m['id'],**v,proof_sha256=sha(f)))
assert len(dns)==6 and len(set(a['firmware'] for a in dns))==6
for r,m,e in passed('power',o,2):
 prior=o/'runs'/m['prior'];before=read(prior/'manifest.json')
 f=e/'postboot/complete.json';p=read(f);v=p['cold'];a=read(e/'preboot/complete.json')
 assert before['intentional_hard_stop'] and before['stopped'] and not before.get('powered_off')and m['server']=='sing-box'
 assert p['ok'] and a['ok'] and a['client']=='passwall2' and len(p['checks'])>=20
 end=p['states'][-1];assert end['stable']>=60 and end['enforcement']=='allowing' and end['phase']=='normal' and all(p['recovered_paths'].values())
 assert len(p['wire_denied'])==4 and all(len(t['detail'])==4 and not any(a['ok']for a in t['detail'].values())for t in p['wire_denied'])
 assert len(v['arrivals'])==4 and sum(v['arrivals'].values())==0 and len(v['pump'])==4 and not sum(t['responses'] for t in v['pump'].values())
 up=[s for s in p['boot_samples'] if s['tcp'] and s['udp'] and not s['dns'] and s['holding'] and s['phase']=='boot_wait']
 assert len(up)>20 and up[-1]['t']-up[0]['t']>=20
 bad=[json.loads(l) for l in (e/'postboot/pgboot-requests').read_text().splitlines()]
 assert any(k[1]=='one.test' and k[2]==503 for k in bad) and any(k[1]=='two.test' and k[2]==204 for k in bad)
 events=[json.loads(i) for i in v['events'].splitlines()]
 guard=next(i['uptime'] for i in events if i['guard_table'])
 lan=next(i['uptime']for i in events if i['lan_addresses'] and any(z.get('scope')=='global' and z.get('family') in ('inet','inet6') for v0 in json.loads(i['lan_addresses']) for z in v0.get('addr_info',[])))
 assert guard<lan
 trips.append(dict(firmware=m['fw'],client=m['combo'],server=m['server'],boot_guard_at=guard,lan_ready_at=lan,receiver_packets=sum(v['arrivals'].values()),attempted=sum(i['attempts']for i in v['pump'].values()),dns_loss_twice=True,timer_rearmed=True,single_target_503=True,denied_probes=16,restored=len(p['recovered_paths']),stable_seconds=end['stable'],checks=len(p['checks']),before=prior.name,after=m['id'],before_sha256=sha(e/'preboot/complete.json'),after_sha256=sha(f)))
assert len(trips)==2
residual=[]
for version in ['v8b',o.name]:
 for fw in ['ow24','ow25']:
  root=P(os.environ['PRIOR']) if version=='v8b' else w
  f=root/'logs'/('resid-'+fw+'-'+version+'.log')
  lines=f.read_text()
  assert 'PASS cleanup' in lines
  data=dict(re.findall('^(clean|path|update|both|recovered) (off|unverified) ',lines,re.M))
  assert data==dict(clean='off',path='off' if version=='v8b' else 'unverified',update='unverified',both='unverified',recovered='off'),data
  residual.append(dict(build=version,firmware=fw,states=data,log_sha256=sha(f)))
table('dns-stress',dns);table('abrupt-restart',trips)
write('listener-regression',{'before_and_after':ab,'inactive_rule_tests':residual})
print('pressure',dict((k,sum(x[k]for x in dns)) for k in ('count','failures','batches','rescans','replies','errors')))
print('power',len(trips),sum(x['attempted']for x in trips),'residual',len(residual))
