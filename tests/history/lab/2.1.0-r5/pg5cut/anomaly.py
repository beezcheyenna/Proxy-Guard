if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,json,os
from pathlib import Path as P
for r in csv.DictReader(open('proof/retest.tsv'),delimiter='\t'):
 if r['events'] not in ('1','0') or (r['step_ack'] and float(r['step_ack'])>40) or (r['decision_to_send'] and float(r['decision_to_send'])>7) or (r['code']!='stock' and float(r['cutoff'])>40):
  print(*(r[x]for x in ['vm','script','trial','pid','pending','exit_flag','pidfd','last_pass','cutoff','notify','result','events']))
  d=next(P('vm/runs').glob('*'+r['vm']+'/*/evidence'))
  t=json.loads((d/(r['trial']+'-measure.json')).read_text())['kill_ns']
  for ln in (d/'steps.tsv').read_text().splitlines():
   z=list(map(int,ln.split()))
   if -50000000<z[14]-t<800000000:print(z[:7],['%.2f'%((v-t)/1e6) if v else '-' for v in z[11:24]])
  if int(r['events'])==2:
   for x in map(json.loads,(d/'after.jsonl').read_text().splitlines()):
    if x.get('trial')==r['trial']:print(x['old'],x['trip'],x['lease'])

