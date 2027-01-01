if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import csv,hashlib,sys
from pathlib import Path as P
old=P((_lab_root + '/sources/2.0.2/r9/output/playwright'))
base=P('output/playwright')
previous=list(csv.DictReader(open((_lab_root + '/sources/2.0.2/r9/validation/checks/screenshots.tsv')),delimiter='\t'))
known={r['file']:r['sha'] for r in previous}
output=[]
for source in ('active','dialogs','timing','forms','save','wizard','langs'):
 for d in sorted((base/source).glob('*')):
  if not (d/'ui.jsonl').exists():continue
  pages=sorted(d.glob('*.png'));changes=[]
  for f in pages:
   k=str(f.relative_to(base))
   sha=hashlib.sha256(f.read_bytes()).hexdigest()
   identical=known.get(k)==sha
   if not identical:changes.append(f.stem)
   output.append([k,sha,known.get(k,''),str(int(identical))])
  print(str(d.relative_to(base)),len(pages),'changed',len(changes),', '.join(changes[:3]))
P('checks/rechecked.tsv').write_text('file\tsha256\tprevious\tidentical\n'+''.join('\t'.join(row)+'\n'for row in output))
