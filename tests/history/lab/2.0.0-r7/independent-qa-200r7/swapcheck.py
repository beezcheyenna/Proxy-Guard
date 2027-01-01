if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def compare(i):
 root,c,d,b=load(i)
 prev=None
 for r in lines(b/'ui.jsonl'):
  k=r.get('id');o=r.get('value');a=r.get('detail') or {}
  if k=='swap4.sample':
   v=[o['phase'],o['mode'],o.get('head'),re.split('[·(（]',o.get('latest') or '')[0][:14],(o.get('web') or '')[:21],a.get('mode'),a.get('enforcement'),a.get('success'),a.get('phase')]
   if prev!=v:print(r['t'][11:22],o['seq'],*v);prev=v
  elif k=='rpc-state':continue
  elif k.startswith('swap4.')and any(k.endswith(x)for x in ('apply','confirmed','healthy','persist','outage','ready')):print(r['t'][11:22],k,o)
 print('shots',sorted(f.name for f in b.glob('mode*.png')))
 print('after',[(r['stage'],r['mode'])for r in lines(d/'ui4-modes.jsonl')])
for i in sys.argv[1:]:
 if i in files:compare(i)

