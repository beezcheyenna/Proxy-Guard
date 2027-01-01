if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import pathlib,time,sys,json,subprocess,os,collections
from pathlib import Path as P
a=P('artifacts')
subprocess.run(['python3','-B','bin/audit.py'],stdout=subprocess.DEVNULL,check=True)
p=json.load(open(a/'progress.json'));z=json.load(open(a/'audit.json'));s=z['summary']
ready=[j for j in p['jobs'] if j['state'] in ('queued','running')]
print(time.strftime('%H:%M:%S',time.gmtime()),p['counts'],'lc',s['lifecycle']['passed'],'grid pass/first/done/total',*[s['compatibility'][k] for k in ('passed','first','finished','total')],'special OK/finished',s['special_completed'],s['special_finished'],'infra',len(s['infra_errors']))
reruns=[]
for key,runs in z['grid'].items():
 if not runs or any(z['ok'] for z in runs):continue
 fw,k,mode=key.split('.')
 args=[fw,'client_guard',k,mode]
 if any(j['args']==args for j in ready):continue
 if len(runs)==1:
  reruns.append(dict(args=args,script='case.py',priority=True))
  print('fresh:',key,runs[0]['reason'][:108])
 else:print('repeated:',key,len(runs),runs[-1]['reason'][:80])
if reruns and '--retry' in sys.argv and ready:
 f=a/('extra-fresh-'+str(time.time_ns())+'.json');t=f.with_suffix('.new');t.write_text(json.dumps(reruns,indent=1));t.replace(f)
if '--details' in sys.argv:
 print('last:',[j['args'][:3]for j in sorted(p['jobs'],key=lambda j:j.get('end',0))[-5:]])
 print('active:',[(j['args'][0]+':'+j['args'][1]+' '+(' '.join(j['args'][2:4])if j['args'][1].startswith('client_') else ''),int(time.time()-j['start']))for j in ready if j['state']=='running'])
 print('special logs needing review:',[j['id'] for j in z['special'] if not j['completed']])
