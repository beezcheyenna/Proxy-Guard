if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,sys
from pathlib import Path
from collections import Counter
def lines(d,k):
 p=d/(k+'.jsonl')
 if p.is_file():
  for l in p.open():
   if l.strip():yield json.loads(l)
def row(folder):
 d=next((d for d in folder.glob('*/evidence') if d.parent.name!='browser'),None)
 if d is None: return
 record=json.load((folder/'case.json').open())
 z=dict(run=folder.name,result=record['result'],package={k:v for k,v in record['kit'].items() if k.endswith(('.ipk','.apk'))})
 metrics={r['step']:r['t']for r in lines(d,'milestones')}
 checks=list(lines(d,'checks'))
 z.update(checks=len(checks),review=[x['key']for x in checks if x['result']!='ok'])
 z['gates']={x['key']:x['seen']for x in checks if x['key'].endswith('.verdict')}
 if (d/'units.log').exists():z['completed']='UNITS-COMPLETE' in (d/'units.log').read_text()
 ui=list(lines(folder/'browser/evidence','ui'))
 if ui:
  z['browser']={r['id']:r['value'] for r in ui if r['id'] in ('complete','after-reload','wizard.port0.next','saved.value','inactive.control','attempt.trial')}
  p=[r['value'] for r in ui if r['id'].startswith('panel.')]
  if p:
   z['panel']=Counter(x[0]+' '+x[1][1][1].split(' ·')[0]for x in p if len(x[1])>1)
   z['http_503']=sum(1 for x in lines(d,'https') if x.get('status')==503)
 if 'natural:start' in metrics and 'natural:end' in metrics:
  a=metrics['natural:start'];b=metrics['natural:end']
  def sel(n):
   return [x for x in lines(d,n) if x.get('start',x['t'])>=a and x['t']<=b]
  ping=sel('ping');z['seconds']=round(b-a,1)
  for k in ('wan4','wan6','gateway4','gateway6'):
   r=[x for x in ping if x['target']==k]
   z[k]=[sum(not x.get('ok')for x in r),len(r)]
  sent=sel('sent');received={x['tag'] for x in lines(d,'arrivals')}
  z['groups']=len(sent);z['lost_groups']=sum(all(x['tag'] not in received for x in r['probes']) for r in sent)
  z['flows']=Counter(x['version']+x['proto'] for r in sent for x in r['probes'])
  z['absent']=Counter(x['version']+x['proto'] for r in sent for x in r['probes'] if x['tag'] not in received)
  z['noecho']=Counter(x['version']+x['proto'] for r in sent for x in r['probes'] if not x.get('echo'))
  z['events']=Counter(r.get('name') for r in sel('events')if r['table']=='passwall'and r['op'] in [12,14])
  z['visits']=Counter(str(r.get('code')or r.get('err')) for r in sel('visits'))
  z['status']=Counter(r['value'].get('enforcement') for r in sel('status'))
  z['reasons']=Counter(r['value'].get('reason') for r in sel('file-events') if r['name']=='status.json')
  z['leases']=Counter((r['value'].get('lease_write') or {}).get('result','-') for r in sel('file-events') if r['name']=='status.json')
  z['audits']=sorted(set(r['decision']['updated'] for r in sel('path-audit') if r['decision'].get('updated') and not r['decision'].get('closed')))
 return z
if __name__=='__main__':
 for path in sys.argv[1:]:
  data=row(Path(path))
  if data: print(json.dumps(data,ensure_ascii=False))
