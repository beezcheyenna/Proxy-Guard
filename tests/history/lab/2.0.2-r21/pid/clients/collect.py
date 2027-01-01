if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil, json, re
h=P('candidate/SHA256SUMS').read_text().split()[0]
baseline='d190568575c1dc82f57fdf671337061469fda1d06604d8b2347c1fc029fcb87f'
dest=P('report/checks/clients')
out=P('report/scripts/clients')
out.mkdir(parents=True,exist_ok=True)
for name in ('build','run','collect.py','bench.c','measure-fast.py'):
 shutil.copy2(P('client')/name,out)
for f in sorted(P('client/runs').glob('*/case.json')):
 c=json.loads(f.read_text())
 if c['ipk']!=h and not (c['ipk']==baseline and '-compare-prev' in f.parts[2]):continue
 if c['result']!='executed' or not c.get('verified'):print(f.parent.name,c['result']);continue
 fw=c['fw']
 g=f.parent/fw
 e=g/'evidence'
 d=dest/f.parent.name
 d.mkdir(exist_ok=True,parents=True)
 meta={k:c[k] for k in ('code','variant','fw','client','scenario','ipk','started','result','verified','finished','kit')}
 vm=c[fw];assert vm['command'][vm['command'].index('-nic')+1]=='none' and vm['command'].count('-netdev')==1
 net=vm['command'][vm['command'].index('-netdev')+1];assert net.startswith('stream,id=only,server=on,addr.type=unix,addr.path='+str(P.cwd()/'vm/staging')+'/') and net.endswith('/link')
 meta['vm']={'base':[P(x).name for x in vm['base_chain']],'nic':'isolated local Unix socket only','exit':vm['exit'],'boot':vm['boot']}
 meta['media']={P(k).name:v for k,v in c['disks'].items()}
 (d/'case.json').write_text(json.dumps(meta,indent=1)+'\n')
 for pat in ('*-measure.json','after.jsonl','counters.jsonl','watch.jsonl','wait.jsonl'):
  for a in e.glob(pat):shutil.copy2(a,d)
 for name in ('proxy_guard_observe.so.txt','fast-state.uc.txt','fast-watch.uc.txt'):
  shutil.copy2(g/name,d)
 packages=[s for s in (e/'packages-after').read_text().splitlines() if re.match(r'^(luci-app-(passwall2?|proxy-guard|homeproxy|nikki|openclash)|xray-core|sing-box|hysteria|naiveproxy|shadowsocks-rust-sslocal|mihomo) - ',s)]
 (d/'versions.txt').write_text('\n'.join((e/'versions').read_text().splitlines()[:7]+packages)+'\n')
 (d/'assertions.log').write_text(''.join(s+'\n' for s in (e/'measure.log').read_text().splitlines() if s.startswith(('PASS ','begin trial ','after ','watches '))))
print('Verified guest records',len(list(dest.glob('*/case.json'))))
