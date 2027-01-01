if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,sys,re
root=P('../output/playwright')
def rows(f):
 return list(csv.DictReader(open('checks/'+f+'.tsv'),delimiter='\t'))
def log(path):
 return [json.loads(r) for r in (root/path/'ui.jsonl').read_text().splitlines()]
data=rows('layout'); shots=rows('图片目录')
fields=rows('metrics')
systems=['is24','ow24']
for fw in systems:
 for w,expected in [(1440,340),(390,326 if fw=='is24' else 380)]:
  targets=('mode','socks_port','diagnostics_interval','diagnostics_ttl')
  measures=[(r['key'],float(r['w']),float(r['h'])) for r in fields if r['theme']==fw and r['suite']=='forms' and int(r['width'])==w and r['key'] in targets and r['tag'] in ('INPUT','SELECT')]
  assert set(q[0] for q in measures)==set(targets),measures
  assert all(abs(x-expected)<.5 and abs(y-42)<.5 for k,x,y in measures),measures
 for w in ['320','390','1440']:
  assert any(e['id']==w+'-days-inside' and e['result']=='match' for e in log('timing/'+fw))
 assert not [e for e in log('active/'+fw) if e.get('result')=='review' or e['id'].startswith('skip-private')]
assert not any(float(y[k])>1 for y in data for k in ('overflow','tabOverflow','widthDelta','edgeDelta','buttonHeightDelta'))
assert len(data)==280,len(data)
print('views',len(data),'controls',len(fields),'screenshots',len(shots))
print('Normal status contrast in sampled views:',sorted(set(r['statusContrast'] for r in data)))
checks=rows('checkbox')
print('flags',len(checks),'max offset from label (px)',max(abs(float(e['centerDelta'])) for e in checks))
assert not [r for r in checks if abs(float(r['centerDelta']))>1.5]
print('reviewed candidates',len(rows('candidates')))
print('screens by system',[(f,sum(1 for r in shots if r['theme']==f)) for f in ('iStoreOS','OpenWrt')])
print('exercised normal, schedule, weekly, API and nested diagnostic fields')
