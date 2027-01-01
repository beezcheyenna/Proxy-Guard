if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,subprocess,time
p=P('artifacts/progress.json')
while True:
 q=json.loads(p.read_text());a=q['counts']
 if time.time()-q['time']>150:print("runner stale");break
 if not a.get('running') and not a.get('queued'):break
 subprocess.run(['python3','-B','bin/checkpoint.py','--retry'],check=True)
 time.sleep(58)
