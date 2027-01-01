if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os,collections as C
for d in sorted(P(os.environ['S']).glob('ow*-h04*/evidence')):
 if not (d/'streams.jsonl').exists():continue
 s=json.loads((d/'summary.json').read_text());z=s.get('result',{});print(d.parent.name,s['finished'],s.get('error',''))
 if not z:continue
 if 'cancel_ack'in z: print('cancel',z['cancel_ack'][:20])
 if 'restart' in z: print('stop',z['stopped'],'restart',z['restart'])
 times=lambda name:[json.loads(l)for l in(d/name).open()]
 post=z['post'];base=post['t']+post['boottime']-post['monotonic']
 rows=[z for group in times('streams.jsonl') for z in group if z[0]>base-0.25]
 stats=times('final/fast-events.jsonl')
 restored=[x['recorded_uptime']for x in stats if x['event']=='fast_restored' and x['recorded_uptime']>=base-.2]
 health=[x['recorded_uptime']for x in times('final/events.jsonl')if x['event']=='healthy' and x['recorded_uptime']>base-.2]
 ok=[row for row in rows if row[-1]]
 print('elapsed',round(z['delta_boottime']-z['delta_monotonic'],2),'base',round(base,3),'healthy',health,'restored',restored,'first',rows[:1],'first ok',ok[:1],'direct',sum(v for k,v in z['delta'].items() if k.startswith('pgwan')))
 if restored:
  print('before fresh health',C.Counter((p,passed)for t,p,passed in rows if t<min(health or restored)),'before restored',C.Counter((p,passed)for t,p,passed in rows if t<min(restored)),'successful',C.Counter(p for t,p,b in ok))
 print('gates',[(x['enforcement'],x['socks_code'])for x in z.get('observations',[])])

