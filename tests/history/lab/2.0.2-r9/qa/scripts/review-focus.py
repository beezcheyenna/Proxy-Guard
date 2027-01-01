if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,sys,re
d=P('output/focus/is24')
q=list(map(json.loads,(d/'ui.jsonl').read_text().splitlines()))
v={x['id']:x['value'] for x in q if 'value' in x}
r,=P('evidence/focus/runs').glob('*/case.json')
case=json.loads(r.read_text())
print(case['result'],v['complete'],len(list(d.glob('*.png'))),[x['id']for x in q if x.get('result')=='review'])
assert case['result']=='executed' and case.get('verified') and v['complete'] and v['service-restored']==dict(enabled=True,mode='monitor',api=True)
for k in ['browser','is24']:
 a=case[k]['command'];assert case[k]['exit']==0 and a[a.index('-nic')+1]=='none'and '-nodefaults'in a and a.count('-netdev')==1 and 'addr.type=unix' in a[a.index('-netdev')+1]
assert 'Version: 2.0.2-9' in (r.parent/'is24/install.txt').read_text()
assert not [x for x in q if x.get('result')=='review' or x['id'].startswith(('error.','exception','skip-private','miss-'))]
assert v['restoring-label']
z=v['geometry.is24-rollback-1440']
assert z['vw']==1440 and z['overflow']==0 and not z['hasSecret']
assert all(max(c['clip'])<=1 for c in z['children'] if 'button'in c['id'].lower())
img=d/'is24-rollback-1440.png'
assert img.exists()
print('focusal rollback screenshot',hashlib.sha256(img.read_bytes()).hexdigest())
P('checks/focus.sha256').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p)+'\n'for p in sorted(d.glob('*.png'))))
