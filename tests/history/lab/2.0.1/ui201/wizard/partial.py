if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,re,collections,sys,os
for folder in P('staging').glob('*/browser'):
 f=folder/'out.raw'
 if not f.is_file():continue
 case=next(P('runs').glob('*'+folder.parent.name+'/case.json'),None)
 if not case:continue
 m=json.loads(case.read_text())
 if len(sys.argv)>1 and not any(x in m['code'] for x in sys.argv[1:]):continue
 data=[]
 with f.open('rb')as fp:
  start=0
  while True:
   try:
    offset=os.lseek(fp.fileno(),start,os.SEEK_DATA)
    end=os.lseek(fp.fileno(),offset,os.SEEK_HOLE)
   except OSError:break
   buf=os.pread(fp.fileno(),end-offset,offset)
   for ev in re.finditer(br'\{"t":"2026-12-26T[0-9:Z.]+","id":[^\n\x00]{1,105000}\}',buf):
    try:data.append(json.loads(ev[0]))
    except Exception:pass
   start=end
   if end<=offset:break
 data=sorted({(x['t'],x['id']):x for x in data}.values(),key=lambda x:x['t'])
 print(m['code'],len(data),data[-1]['id']if data else '-',collections.Counter((e['id'].split('.')[0]for e in data if e.get('result')=='review')))
 for ev in data:
  if ev['id'].endswith('.summary') and '-plan-' in ev['id']:print(ev['id'],ev['value'][14])
  if ev['id'].endswith('.plan.new-session'):print(ev['id'],ev['value'])
  if ev['id'].startswith('action.'):print(ev['id'],ev['value'])
  if ev.get('result')=='review':print(str(ev)[:180])
