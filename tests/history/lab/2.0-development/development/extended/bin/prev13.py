if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

from collections import Counter
a=P(os.environ['PRIOR'])/'artifacts/v10/results'
def before(name):
 return list(csv.DictReader((a/(name+'.csv')).open(encoding='utf-8-sig')))
def get(key):return read(a/(key+'.json'))
b=get('build-validation')
assert b['source']['source_digest']=='e78a4d3f682f700ee9aa1c1aa3f3cac4de57d0c23f3562c4b79c2d69420cf268'
assert sha(a.parent/'approved-set/SHA256SUMS')==b['source']['manifest_sha256']
raw={r['job']:r for r in before('cases')}
observations=get('rerun-findings')
assert len(raw)==580 and {k for k,v in raw.items() if v['passed']!='True'}==set(observations)
repeated=[];old_ui=before('luci-initial');uis=before('luci')+before('luci-cross')
assert len(old_ui)==13 and len(uis)==414
for row in old_ui:
 key=row['verified_by'];assert any(j['browser_run']==key and j['firmware']==row['firmware'] and j['group']==row['group'] and j['passed']=='True' for j in uis)
for k,e in sorted(observations.items()):
 r=raw[k];links=e['comparisons'].split()
 assert links and all(raw[s]['passed']=='True' and raw[s]['test']==r['test'] and raw[s]['firmware']==r['firmware']for s in links)
 repeated.append(dict(job=k,firmware=r['firmware'],test=r['test'],parameters=r['parameters'],prior_run=r['run'],prior_manifest_sha256=r['manifest_sha256'],**e,follow_up_runs=' '.join(raw[x]['run'] for x in links)))
assert len(repeated)==44
stable=[r for r in before('endurance') if r['duration_s']=='7200']
assert len(stable)==6 and all(r['samples']=='480' and r['requests']=='1920' and r['timeouts']==r['process_changes']=='0'for r in stable)
assert all(r['tests']==r['both_complete'] and r['lan_capture_drops']==r['peer_capture_drops']=='0'for r in before('endurance-capture'))
assert all(not x['ok'] for x in get('runtime-audit')['findings'])
assert len(get('structured-audit')['rejected_zero_exit'])==2
table('previous-reviews',repeated);table('previous-browser-observations',old_ui)
table('previous-endurance',stable)
save('previous-validation',dict(scope='Pre-optimization comparison build only. Separate from delivery results.',source_sha256=b['source']['source_digest'],set_sha256=b['source']['manifest_sha256'],runs=len(raw),original_pass=sum(x['passed']=='True' for x in raw.values()),observations=len(repeated),false_zero_exits=len(get('structured-audit')['rejected_zero_exit']),categories=dict(Counter(x['type'] for x in repeated)),browser_scenarios=len(uis),browser_rechecks=len(old_ui),client_modes=len(before('clients')),client_checks=sum(int(r['checks'])for r in before('clients')),two_hour_guests=len(stable),two_hour_requests=sum(int(r['requests'])for r in stable),traffic_trials=len(before('traffic')),traffic_requests=sum(int(r['total'])for r in before('traffic')),late_replies=get('delayed-replies'),logs_scanned=get('runtime-audit')['scanned_logs'],hashes={f.name:sha(f)for f in a.glob('*')if f.is_file() and f.suffix in ['.json','.csv']}))
print('prior build',len(repeated),'reviewed',len(old_ui),'browser follow-ups',len(stable),'long observations')
