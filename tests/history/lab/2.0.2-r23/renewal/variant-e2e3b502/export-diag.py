if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from hashlib import sha256
import json,shutil,sys
Q=P.cwd()
base=Q.parent/'2.0.2-r22'
root=Q/'proof';root.mkdir(mode=0o700,exist_ok=True)
refhash='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
assert sha256(next((Q/'candidate').glob('*.ipk')).read_bytes()).hexdigest()==refhash
def copy(p,tgt):
 tgt.mkdir(exist_ok=True,parents=True)
 assert p.is_file() and not p.is_symlink()
 shutil.copy2(p,tgt/p.name)
for key in ('client/observe-renew.c','client/record-renew.py','vm/renew/route.py','vm/renew/client/measure.py','renew.sh','client/vm-load-readings.py','client/make-load.py','vm/load/route.py','vm/load/client/measure.py','load.sh','pair.sh','series.sh','client/bench.c','client/watch-time.c','client/make-series.py','client/vm-readings.py','vm/life/client/measure.py','vm/series/client/measure.py','vm/life/route.py','vm/series/route.py','client/wave','client/run','vm/logs/vm.jsonl','export-diag.py','aligned.sh','vm/synced/route.py','vm/synced/client/measure.py','client/bench-synced.c','client/observe-synced.c','client/align.py','regression_jobs.py','vm/renew/client/init.sh'):
 p=P(key);
 if p.is_file():copy(p,root/'tests'/p.parent)
for f in sorted(Q.glob('*/runs/*/case.json')):
 c=json.loads(f.read_text());fw=c['fw'];d=f.parent/fw;ev=d/'evidence'
 if c['result']=='in-progress':continue
 section=f.parents[2].name
 if section not in ('renew','load','series','client','synced') or c['scenario'] not in ('ss-candidate','tproxy-candidate','ss-prev','tproxy-prev'):continue
 ref=json.loads(next((base/'repeat/runs').glob('*'+fw+'*/case.json')).read_text())
 meta=c[fw];cmd=meta['command']
 control=section=='synced' and c['scenario'].endswith('-prev')
 if section=='synced':
  assert c['tested_revision']== ('r22' if control else 'r23')
  assert c['variant']=='2.0.2-'+c['tested_revision']
 assert c['ipk']==(ref['ipk'] if control else refhash) and ref['ipk']=='5a1ceedb319102757ec92bd6eb14dd1927744a98a6c556aaef0a0821ccea924c'
 assert ref[fw]['base_chain']==meta['base_chain']
 expected={k:v for k,v in ref['disks'].items() if not k.endswith('/kit.raw')}
 assert expected=={k:v for k,v in c['disks'].items() if not k.endswith('/kit.raw')}
 diff={k for k in c['kit'].keys()|ref['kit'].keys() if c['kit'].get(k)!=ref['kit'].get(k)}
 exp={'guest/init.sh'}
 if not control:exp.update(('version','luci-app-proxy-guard_2.0.2-23_x86_64.ipk','luci-app-proxy-guard_2.0.2-22_x86_64.ipk'))
 if section!='client':exp.update(('guest/measure.py','guest/watch-time'))
 if section=='synced':exp.add('guest/bench')
 assert diff==exp,(diff,exp)
 assert cmd[cmd.index('-nic')+1]=='none' and cmd.count('-netdev')==1 and cmd[cmd.index('-netdev')+1].startswith('stream,id=only,server=on,addr.type=unix,addr.path='+str(Q/'vm/staging')+'/')
 assert (d/'proxy_guard_observe.so.txt').read_text().split()[0]==('0fcfd370c5602544fb63196c46258ec673bd9a2ce9739836d00a560d7ae8305f' if control else '40490cce9004fa94caca90725e12316b4b27495c453874bae83222e72a5a2a55')
 assert ('luci-app-proxy-guard - 2.0.2-'+('22' if control else '23')) in (ev/'packages-after').read_text()
 out=root/('control' if control else 'cases')/f.parent.name;out.mkdir(exist_ok=True,parents=True)
 info={k:c[k] for k in ('fw','client','scenario','variant','started','finished','ipk','result','kit')}
 info.update(type=section,verified=c.get('verified'),exited=meta.get('exit'),boot=meta.get('boot'),nic='isolated unix socket only',kit_delta=sorted(diff),media={P(k).name:v for k,v in expected.items()},base=[P(x).name for x in meta['base_chain']])
 (out/'run.json').write_text(json.dumps(info,indent=2)+'\n')
 for pat in ['*-measure.json','*-timeline.tsv','*-updates.tsv','after.jsonl','counters.jsonl','watch.jsonl','pretrial.jsonl','tracer.jsonl','cpu.jsonl','wait.jsonl']:
  for a in ev.glob(pat):copy(a,out)
 for name in ['proxy_guard_observe.so.txt','fast-watch.uc.txt','fast-state.uc.txt']:copy(d/name,out)
 if (f.parent/'host-times.txt').is_file():copy(f.parent/'host-times.txt',out)
 (out/'tested.txt').write_text('\n'.join(s for s in (ev/'packages-after').read_text().splitlines() if s.startswith(('luci-app-proxy-guard - ','luci-app-passwall','sing-box - ','shadowsocks-rust-sslocal - ')))+'\n')
 (out/'assertions.log').write_text('\n'.join(s for s in (ev/'measure.log').read_text(errors='ignore').splitlines() if s.startswith(('PASS ','after ','begin trial ','LAT22 ','ALIGNED ','Traceback','AssertionError','RuntimeError','TimeoutError')))+'\n')
 print(out.name,info['result'],len(list(out.glob('*-measure.json'))))
