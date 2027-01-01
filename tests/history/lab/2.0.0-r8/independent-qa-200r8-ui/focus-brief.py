if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,glob
d={r["id"]:r["value"]for r in map(json.loads,open(glob.glob("runs/*57c9a39f/browser/evidence/ui.jsonl")[0]))}
for x in d['css']:
 print(x['id'],x['rect']['x'],x['rect']['width'],x['min'],x['max'])
 if 'dns_ports' in x['id'] or 'add' in x['id']:
  print([(a[1][:55],a[2][:90])for a in x['matched']][-6:])
print(d['tab-to-plus'])
print([(k,v['maxX'])for k,v in d.items()if k.startswith('geometry.')and v['maxX']])
print([v for v in d['events'] if v[0]=='click'])
print([(r["id"],str(r["value"])[:50])for r in map(json.loads,open(glob.glob("runs/*57c9a39f/browser/evidence/ui.jsonl")[0])) if r.get("result")=="review"])
