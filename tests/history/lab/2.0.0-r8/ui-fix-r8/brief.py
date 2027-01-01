if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,sys,collections,subprocess as sp
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text())
 if len(sys.argv)>1 and not any(k in m['code'] for k in sys.argv[1:]):continue
 log=p.parent/'browser/evidence/ui.jsonl'
 f=P('staging')/p.parent.name.split('-')[-1]/'browser/out.raw'
 data=log.read_text() if log.exists()else sp.run(['debugfs','-R','cat /ui.jsonl',str(f)],capture_output=True).stdout.decode(errors='ignore')if f.exists()else ''
 events=[]
 for line in data.splitlines():
  try:events.append(json.loads(line))
  except Exception:pass
 print(m['code'],p.parent.name[-8:],m['result'],len(events),str(events[-1]['id'])[:48] if events else '',str(m.get('error',''))[:38])
 if not (p.parent/m['fw']/'ui-modes.txt').is_file():continue
 for e in events:
  if e.get('result')=='review' or e['id'] in ['driver-error','hidden-320.tab','public.reload','web.reload','invalid.feedback','verdict','banner-ru-320.web','zoom.extension','edge.scope.gap','edge.scope.border','edge.scope.center','toggle.access.guard','toggle.access.monitor']:
   print(e['id'],str(e.get('value'))[:156],str(e.get('detail',''))[:123])
