if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inspect_runs import *
import shutil,sys
old=P(sys.argv[1])
for f in ('docs.log','unittests.log','core_test.log','heartbeat_api_test.log','qa-24-x86_64.log','qa-25-x86_64.log'):
 shutil.copyfile(P('r3/logs',f),P('report',f))
for v in ('r2','r3'):
 p=P(v)/'kit'
 assert all(sha(p/y)==x for x,y in map(str.split,(p/'SHA256SUMS').read_text().splitlines()))
 shutil.copyfile(p/'SHA256SUMS',P('report',v+'-lab.sha256'))
 shutil.copyfile(p/'files.json',P('report',v+'-lab.json'))
files=[]
for ver in ('24','25'):
 base=P('r3/out',ver+'-x86_64')
 hist=old/'out'/base.name
 meta=json.loads((base/'result.json').read_text())
 assert sha(base/meta['filename'])==meta['sha256']
 (P('report')/('build-'+ver+'.json')).write_text(json.dumps(meta,indent=2)+'\n')
 for f in sorted((base/'native').glob('*')):
  a,b=sha(hist/'native'/f.name),sha(f)
  assert (a==b)==(f.name!='proxy-guard-core')
  files.append(dict(target=ver,name=f.name,r2=a,r3=b,identical=a==b))
 fw='ow'+ver
 run=next(P('r3/vm/runs').glob('*'+fw+'*'))
 status=json.loads((run/'case.json').read_text())
 assert status.get('verified') and status[fw]['exit']==0 and not any(status['tests'].values())
 assert status['result']=='executed'
 p=P('report',fw);p.mkdir(exist_ok=True)
 e=run/fw/'evidence'
 for f in ('tls-guest-context.json','install.json','protocol.log','tls.log','tls-results.jsonl','loopback.log','install.log'):
  if (e/f).exists():shutil.copyfile(e/f,p/f)
 shutil.copyfile(run/fw/'clean.txt',p/'firmware.txt')
 shutil.copyfile(run/'case.json',p/'case.json')
 results=[json.loads(s) for s in (e/'tls-results.jsonl').read_text().splitlines()]
 assert len(results)==(17 if ver=='24'else 32)
 assert all(('PASS '+item['case']+':') in (e/'tls.log').read_text()for item in results)
 with (p/'tls.tsv').open('w',encoding='utf-8-sig')as f:
  w=csv.writer(f,delimiter='\t',lineterminator='\n')
  w.writerow(('case','assertions','TLS','group','serverAttempts','curlCode','HTTP','reason','elapsedMs'))
  for item in results:
   res=item['result'];endpoint=item['established'][0]if item['established']else [None,None]
   w.writerow([item['case'],'PASS',*endpoint,item['server_attempts'],res.get('rc'),res.get('code'),res.get('reason'),item['wall_ms']])
 print(fw, len(results), 'TLS assertions verified')
report('native',files)
a,b=(json.loads((P('report')/(v+'-lab.json')).read_text())['luci-app-proxy-guard']for v in ('r2','r3'))
assert a['files'].keys()==b['files'].keys() and len(a['files'])==105
changed=[f for f in a['files'] if a['files'][f]!=b['files'][f]]
print('diff',len(changed),changed[:11])
assert all('www/luci-static/' in f or P(f).name in ('extensions.lua','worker.lua','core.lua','proxy-guard-core') for f in changed)
(P('report')/'changed.txt').write_text('\n'.join(changed)+'\n')
