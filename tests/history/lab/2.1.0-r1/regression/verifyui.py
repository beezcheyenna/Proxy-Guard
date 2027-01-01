if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,csv,collections,shutil
def rows(p):return [json.loads(s)for s in p.read_text().splitlines()]
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
result=[]; shots=[]
for cf in sorted(P('ui/vm/runs').glob('*/case.json')):
 c=json.loads(cf.read_text())
 if c['result']!='executed':continue
 assert c['verified'] and c['steps']==dict(baseline=0,candidate=0,touch=0,live=0)
 fw=c['fw'];e=cf.parent/'browser/evidence'
 def samples(name):
  root=e/name
  allrows=rows(root/'ui.jsonl')
  rev={x['value']for x in allrows if x['id']=='revision'}
  assert rev==({'2.1.0 (r1)'}if name=='candidate' else {'2.0.2 (r23)'}),rev
  return {x['id'].split('.',1)[1]:x['value'] for x in allrows if x['id'].startswith('geometry.')}
 prev=samples('baseline');next1=samples('candidate')
 assert set(prev)==set(next1)
 for key,rec in next1.items():
  prior=prev[key];title=key.split('-')[0]
  name=key+('-status' if key.startswith('disabled-')else '')+'.png'
  new=e/'candidate'/name;old=e/'baseline'/name
  assert new.exists() and old.exists(),name
  result.append(dict(firmware=fw,id=key,state=rec['state'],width=rec['screen'][0],background=rec['panel']['bg'],color=rec['panel']['color'],clipped=len(rec['bad']),overflow=rec['overflow'],same_image=digest(old)==digest(new),sha256=digest(new)))
 for f in sorted(e.glob('*/*.png')):shots.append(dict(firmware=fw,path=str(f),sha256=digest(f)))
 print(fw,c['steps'],len(prev),'status comparisons',len(list(e.glob('*/*.png'))),'images')
for name,rs in [('ui.tsv',result),('screens.tsv',shots)]:
 if not rs:continue
 with P('report',name).open('w')as f:
  out=csv.DictWriter(f,rs[0].keys(),delimiter='\t',lineterminator='\n');out.writeheader();out.writerows(rs)
print('screens',len(shots),'panels',len(result),'matching',sum(x['same_image'] for x in result),'clipped',sum(x['clipped']for x in result),'overflow',sum(x['overflow'] for x in result))
print(collections.Counter(x['state']for x in result))

