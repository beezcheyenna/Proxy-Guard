if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

exec(open('bin/reportGate24.py').read())
import re,os,hashlib,json
from pathlib import Path as P
import csv
def include(z):
 assert z.is_file() and not z.is_symlink()
 assert re.fullmatch('[a-z0-9-]+[.](csv|json)',z.name),z.name
 v=z.read_bytes()
 assert not re.search(br'(?i)private key|Users/|/srv/|home/|192[.]168[.]|Authorization:|passwd|password[=:]|token[=:]',v),z.name
 if z.name.endswith('.json'):json.loads(v)
 else:
  rows=list(csv.reader(v.decode('utf-8-sig').splitlines()));assert rows and all(len(row)==len(rows[0])for row in rows)
 assert 0<len(v)<10000000 and z.name not in selected,z.name
 selected[z.name]=v
selected={}
for f in sorted(dest.glob('*')):
 if f.suffix in ('.json','.csv')and f.name not in ('summary.json','checksums.json'):include(f)
selected['summary.json']=(json.dumps(metrics,indent=1,ensure_ascii=False)+'\n').encode()
selected['checksums.json']=(json.dumps({n:hashlib.sha256(v).hexdigest()for n,v in selected.items()},indent=1,sort_keys=True)+'\n').encode()
assert sum(map(len,selected.values()))<28500000
print('checked',len(selected),sum(map(len,selected.values())))
if '--seal'in sys.argv:
 target=o/('complete24'if metrics['full_validation']=='verified'else'snapshot24')
 target.mkdir(mode=0o700)
 for name,data in selected.items():
  with (target/name).open('xb')as output:output.write(data)
  assert (target/name).read_bytes()==data
 print('verified',sha(target/'checksums.json'))
