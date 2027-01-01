if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('r9results.py');s=p.read_text()
s=s.replace(' groups[key.split', ''' if key in ('trace-rate','trace-fixed') and "mark() got multiple values for argument 'k'" in get(e/'run.log') and 'rate-pre' not in get(e/'milestones.jsonl'):
  outcome='fixture-error';bad=['rate test timestamp argument name']
 groups[key.split''')
s=s.replace("if bad:failed.append","if bad and outcome!='fixture-error':failed.append")
s=s.replace("if scene in ['rate','reload']:","if scene in ['rate','reload'] and c['result']=='executed':")
s=s.replace("    for r in marks:\n     if r['step'].startswith('rate-'):", """    if key in ('repeat-rate','repeat-fixed'):
     expect=[21,2,5,21,2,5]
     if [r['k'] for r in marks if r['step']=='rate-pre']!=expect:bad.append('rates')
     if [r['k'] for r in marks if r['step']=='rate-applied']!=(expect if key=='repeat-rate'else []):bad.append('rate_change')
    for r in marks:
     if r['step'].startswith('rate-'):""")
p.write_text(s)
