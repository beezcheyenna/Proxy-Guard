if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
s=P(os.environ['S'])
t=P('bin/fullwake.py').read_text()
t=t.replace("'h04plain')","'h04plain','h04micro')").replace("time.sleep(int(args.get('sleep','9')))","time.sleep(float(args.get('sleep','9')))").replace('time.sleep(.4)','time.sleep(.025)')
P('bin/short.py').write_text(t)
base=(s/'h04notify.py').read_text()
base=base.replace('time.sleep(.085)','time.sleep(.035)').replace('time.monotonic()+43','time.monotonic()+16').replace('c.settimeout(.36)','c.settimeout(.16)')
a=base.index("  if label=='notify':")
b=base.index("  sample('awake')",a)
base=base[:a]+"""  assert label in ['raw','notify']
  os.sync()
  import datetime
  def gate():
   table=json.loads(run('nft','-j','list','set','inet','proxy_guard','resume_times'))['nftables']
   meta=next(f['set'] for f in table if f.get('set'))
   if not meta.get('elem'):return []
   return [datetime.datetime.fromisoformat(x).replace(tzinfo=datetime.timezone.utc).timestamp() for x in meta['elem'][0]['range']]
  def measure():
   return {'wall':time.time(),'mono':time.monotonic(),'boot':time.clock_gettime(time.CLOCK_BOOTTIME),'epoch':text('clock-epoch'),'last_health':read('status.json').get('last_probe_id'),'fast':read('fast.json').get('phase')}
  def fresh():
   g=gate()
   return g if g and g[1]-time.time()>2.0 else None
  g=until(fresh,18,'fresh permit',.025)
  if label=='notify':
   run('ucode',hook,'prepare-sleep')
   assert not gate() and (text('clock-epoch')or'').startswith('pending:sleep:')
  pre=measure()
  Path('/sys/power/state').write_text('mem\\n')
  post=measure()
  after_gate=gate()
  if label=='notify':run('ucode',hook,'post-resume')
  result.update(suspended=True,pre=pre,post=post,window=g,after=after_gate,slept=post['boot']-pre['boot']-post['mono']+pre['mono'],remaining=g[1]-post['wall'])
  event('woke',**result['post'],remaining=result['remaining']) if False else dump('timing.json',result)
  nft('after-suspend')
  time.sleep(3)
"""+base[b:]
base=base.replace("  event('woke',**result['post'],remaining=result['remaining']) if False else dump('timing.json',result)","  dump('timing.json',result)")
compile(base,'short','exec')
(s/'h04micro.py').write_text(base)
