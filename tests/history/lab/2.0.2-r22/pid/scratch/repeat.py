if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil, json, re, hashlib
src=P.cwd()
prior=src.parent/'2.0.2-r21'
h=P('candidate/SHA256SUMS').read_text().split()[0]
baseline=P('vm/prev/SHA256SUMS').read_text().split()[0]
root=P('report')
dest=root/'checks/clients'
out=root/'scripts/clients'
out.mkdir(parents=True,exist_ok=True)
for name in ('wave','run','fwrun','bench.c','reload.c'):
 shutil.copy2(P('client')/name,out)
for name in ('lifecycle.c','analyze','qa.nft','gencheck.c','probe-build','pack'):
 shutil.copy2(P('scratch')/name,out)
for path in ('vm/life/client/measure.py','vm/fwtest/client/measure.py'):
 shutil.copy2(path,out/(P(path).parts[1]+'-measure.py'))
for source in (src,):
 for f in sorted((source/'repeat/runs').glob('*/case.json')):
  c=json.loads(f.read_text())
  fw=c['fw'];g=f.parent/fw;e=g/'evidence'
  if c['ipk'] not in (baseline,h):
   if c['scenario']=='update-prev' and source==prior:ver='r20'
   else:continue
  else:ver='r21' if c['ipk']==baseline else 'r22'
  if c['result']!='executed' or not c.get('verified'):
   print(f.parent.name,c['result'])
   if c['result']!='in-progress' and (e/'measure.log').exists():
    dst=root/'checks/first'
    dst.mkdir(parents=True,exist_ok=True)
    (dst/(f.parent.name+'.log')).write_text((e/'measure.log').read_text().split('Traceback')[-1][-800:])
   continue
  d=dest/'repeat'/f.parent.name
  d.mkdir(exist_ok=True,parents=True)
  meta={k:c[k] for k in ('code','variant','fw','client','scenario','ipk','started','result','verified','finished','kit')}
  vm=c[fw]
  assert vm['command'][vm['command'].index('-nic')+1]=='none' and vm['command'].count('-netdev')==1
  net=vm['command'][vm['command'].index('-netdev')+1]
  assert net.startswith('stream,id=only,server=on,addr.type=unix,addr.path='+str(source/'vm/staging')+'/') and net.endswith('/link')
  meta['vm']={'base':[P(x).name for x in vm['base_chain']],'nic':'isolated local Unix socket only','exit':vm['exit'],'boot':vm['boot']}
  meta['media']={P(k).name:v for k,v in c['disks'].items()}
  (d/'case.json').write_text(json.dumps(meta,indent=1)+'\n')
  for pat in ('*-measure.json','after.jsonl','counters.jsonl','watch.jsonl','wait.jsonl','steady.jsonl','cycle.jsonl','restart.jsonl','during_reload.jsonl','fw4check.jsonl','contention.jsonl','replacement.jsonl','update.jsonl'):
   for a in e.glob(pat):shutil.copy2(a,d)
  for name in ('proxy_guard_observe.so.txt','fast-state.uc.txt','fast-watch.uc.txt'):
   shutil.copy2(g/name,d)
  packages=[s for s in (e/'packages-after').read_text().splitlines() if re.match(r'^(luci-app-(passwall2?|proxy-guard|homeproxy|nikki|openclash)|xray-core|sing-box|hysteria|naiveproxy|shadowsocks-rust-sslocal|mihomo) - ',s)]
  (d/'versions.txt').write_text('\n'.join((e/'versions').read_text().splitlines()[:7]+packages)+'\n')
  (d/'assertions.log').write_text(''.join(s+'\n' for s in (e/'measure.log').read_text().splitlines() if s.startswith(('PASS ','begin trial ','after ','watches ','OBSERVED ','UPDATE ','RELOAD '))))
for ver in ('r20','r21','r22'):
 print(ver,'verified client cases',len(list((dest/ver).glob('*/case.json'))))
