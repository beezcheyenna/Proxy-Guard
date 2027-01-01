if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from hashlib import sha256
import sys, json, csv
base=P('output/playwright')
prev=P(sys.argv[1])/'output/playwright'
def digest(p):return sha256(p.read_bytes()).hexdigest()
with open('checks/告警对照.tsv','w') as out:
 w=csv.writer(out,delimiter='\t',lineterminator='\n')
 w.writerow(['file','r13','r14','identical'])
 for fw in ['is24','ow24']:
  for run,num in [('pilot',30),('timing',20)]:
   g=P('checks/guest')/run/fw
   details=json.loads((g/'case.json').read_text())
   assert details['variant']=='2.0.2-r14' and details['verified'] and details['result']=='executed'
   for guest in (fw,'browser'):
    args=details[guest]['command']
    assert args[args.index('-nic')+1]=='none'
    assert args.count('-netdev')==1 and 'addr.type=unix' in args[args.index('-netdev')+1]
   inst=(g/'install.txt').read_text()
   assert 'Version: 2.0.2-14' in inst and 'Not found' not in inst
   assert len(list((base/run/fw).glob('*.png')))==num
   for p in (base/run/fw).glob('*.png'):
    raw=p.read_bytes()
    assert raw.startswith(b'\x89PNG\r\n\x1a\n') and raw.endswith(b'IEND\xaeB\x60\x82'),p
  warnings=sorted(f for f in (base/'timing'/fw).glob('*.png') if 'normal' not in f.name and 'page' not in f.name)
  assert len(warnings)==8
  matches=0
  for p in warnings:
   k=p.relative_to(base)
   a,b=digest(prev/k),digest(p)
   w.writerow([k,a,b,int(a==b)])
   matches+=int(a==b)
  print(fw,'both VM pairs isolated, 50 complete screenshots, warning and error areas identical:',matches,'of',len(warnings))

