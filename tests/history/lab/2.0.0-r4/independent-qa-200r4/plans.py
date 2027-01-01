if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json
base=json.loads(P('inventory/original.json').read_text())
p=P('plans');p.mkdir(exist_ok=True)
mapping={}
def emit(name,ids,extra=[]):
 items=[base.pop(k)['task'] for k in ids]+[s.split()for s in extra]
 for j,key in enumerate(ids):mapping[f'{name}/{j:03}']=key
 (p/(name+'.txt')).write_text(''.join(' '.join(r)+'\n'for r in items))
 print(name,len(items))
emit('priority','pw-ping/000 pw-stock/001 pw-stock/002 pw-reference/000 pw-setting/000 pw-setting/001 pw-ping/002 pw-live2/000 pw-waves/001 pw-waves/002 pw-stock/000 pw-waves/000'.split(),['is25 pwsr house vless tcp native ping waves builtin','ow24 pwxr house vless tcp native ping waves'])
emit('screen',[k for k in sorted(base)if k.startswith(('ui-confirm/','ui-inactive/','screenshots2/'))],['ow24 none ui-bounds same-time','ow25 pwxr ui-board en-US standard'])
emit('browser',[k for k,r in base.items() if r['task'][2].startswith('ui-')])
emit('matrix',[k for k,r in base.items()if r['task'][2]in ('cycle','smoke','calibrate')])
emit('home',[k for k,r in base.items() if r['task'][2]in ('watch','house','houseweb','interval')],['is25 pwsr house vless tcp native ping 157','is24 pwsr houseweb vless tcp native ping bursts 155','is25 pwxr house vless tcp native ping 155'])
emit('functions',list(base))
assert len(mapping)==len(set(mapping.values()))==180 and not base
P('inventory/mapping.json').write_text(json.dumps(mapping,indent=1))
