if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,pathlib
def status(d):
 f=d/'pg-native-status-history.jsonl'
 if not f.is_file():return []
 return [json.loads(x)for x in f.read_text().splitlines()if x]
def detail(candidate,tag):
 k=tag.split('.');f=pathlib.Path('artifacts/runs')/candidate['id']/'evidence'
 if 'client_pair' in candidate['id']:f=f/'client-pair'/k[2]
 z=status(f)
 if not z:return {}
 states=[];before=None;dns=[];udp=[]
 for x in z:
  s=x.get('status',{}); t=round(x['observed_monotonic'],1);fw=s.get('fast_watch') or {};hb=s.get('heartbeat')or{};u=s.get('udp_probe')or{}
  v=(s.get('enforcement'),fw.get('phase'),s.get('reason'),s.get('last_probe_ok'),hb.get('last_ok'))
  if v!=before:states.append((t,*v))
  before=v
  if u.get('ok') is False and (not udp or udp[-1]['round']!=u.get('round')):udp.append(dict(t=t,round=u.get('round'),timeout=u.get('timed_out'),ms=u.get('milliseconds'),code=u.get('code'),hb=hb.get('last_ok'),exit=(s.get('exit_check')or{}).get('outcome')))
  if fw.get('dns')is False:dns.append(t)
 return dict(transitions=states,udp_errors=udp,dns_errors=dns,elapsed=fw.get('stable_elapsed'))
output=[]
for k,v in json.load(open('artifacts/audit.json'))['grid'].items():
 for x in v:
  if not x['ok']:
   summary=detail(x,k);output.append(dict(cell=k,entry=x,history=summary))
   print(k,x['reason'][:41],str([(it['t'],it['ms'],it['hb'],it['exit'])for it in summary.get('udp_errors',[])][-2:])[:85],str(summary.get('transitions',[None])[-1])[:85])
pathlib.Path('artifacts/observed-failures.json').write_text(json.dumps(output,ensure_ascii=False,indent=1))
