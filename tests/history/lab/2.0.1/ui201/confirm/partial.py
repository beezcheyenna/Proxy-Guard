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
   for ev in re.finditer(br'\{"t":"2026-12-2[67]T[0-9:Z.]+","id":[^\n\x00]{1,105000}\}',buf):
    try:data.append(json.loads(ev[0]))
    except Exception:pass
   start=end
   if end<=offset:break
 data=sorted({(x['t'],x['id']):x for x in data}.values(),key=lambda x:x['t'])
 for e in data:
  if any(k in e['id']for k in ['.only','.uuid.confirm','.clear.confirm','.original.result','.unsaved.result','.official.port','.official.success','.rpc','.safety'])or e.get('result')=='review':print(e['id'],e.get('result'),str(e.get('value'))[:251],str(e.get('detail'))[:135])
