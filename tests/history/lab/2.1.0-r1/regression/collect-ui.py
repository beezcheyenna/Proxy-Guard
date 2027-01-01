if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,hashlib,csv,shutil
def load(p):return json.loads(p.read_text())
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
report=P('report')
records=list(csv.DictReader((report/'ui.tsv').open(),delimiter='\t'))
assert len(records)==126
for row in records:
 assert row['same_image']=='True' and not int(row['overflow']) and not int(row['clipped'])
 fw=row['firmware'];key=row['id']
 p=next(P('ui/vm/runs').glob('*-'+fw+'-*/browser/evidence/candidate/'+key+('-status' if key.startswith('disabled-')else '')+'.png'))
 q=report/'ui'/fw
 assert digest(p)==row['sha256']
 q.mkdir(exist_ok=True,parents=True);shutil.copyfile(p,q/(key+'.png'))
print('PASS',len(records),'panel crops',sorted({row['width']for row in records}),sorted({row['firmware'] for row in records}))
