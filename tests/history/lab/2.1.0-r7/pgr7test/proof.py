if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,os,hashlib,math,sys,re,statistics
from collections import Counter,defaultdict
V=P(os.environ['V']);T=P(os.environ['T']);R=P(os.environ['R'])
final='--final'in sys.argv
def read(n):return list(csv.DictReader(open('report/'+n+'.tsv'),delimiter='\t'))
def wr(n,rows):
 if not rows:return
 with open('report/'+n+'.tsv','w')as h:
  w=csv.DictWriter(h,fieldnames=list(rows[0]),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(rows)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def js(p):return json.loads(p.read_text())
def lines(p):return list(map(json.loads,p.read_text().splitlines()))if p.exists()else []
def ms(t):return round(t/1e6,6)
cs=read('inventory');a=read('samples')
vm={};subs={};bad=[];partial=[];hardware=[];valid={}
for p in sorted((V/'raw').glob('*/runs/*/case.json')):
 c=js(p);k=p.parent.name[-8:]
 if c['result']=='in-progress':assert not final;continue
 vm[k]=c;d=p.parent/'ow24/evidence';pack=(d/'packages-after').read_text()
 assert 'luci-app-passwall2 - 26.12.1-r1\n'in pack and 'sing-box - 1.14.11\n'in pack and ('luci-app-proxy-guard - 2.1.0-'+c['variant'][-1]+'\n')in pack
 z=next(z for z in cs if z['id']==k)
 assert c['label']==z['label']
 g=P('vm',c['script'],'client')
 for name,x in c['kit'].items():
  if name.startswith('guest/'):
   assert x==sha(g/P(name).relative_to('guest')),(k,name)
 q=c['ow24']
 assert not q.get('stop_note') and q['exit']==0
 mdir=P(os.environ['R6'])if c['variant'].endswith('r6') else R
 files=js(mdir/'candidate/files.json')['luci-app-proxy-guard']['files']
 for name in ['proxy_guard_observe.so','fast-watch.uc','fast-state.uc']:
  hh=next(h for f,h in files.items()if f.endswith(name))
  assert hh in (d.parent/(name+'.txt')).read_text()
 assert q['command'][q['command'].index('-m')+1]=='2050'
 hardware.append(dict(label=c['label'],id=k,boot=q['started'],stop=q['stopped'],pid=q['pid'],fw='OpenWrt 24.10.8',kernel='6.6.144',cpu=3,memory=2050,passwall2='26.12.1-r1',singbox='1.14.11',version=c['variant'],status=c['result'],source_sha=sha(p)))
 if c['result']=='executed':valid[c['label']]=c;continue
 for f in sorted(d.glob('*-measure.json')):
  name=f.name[:-13];ss=d/(name+'-stderr.txt')
  if not f.stat().st_size:
   bad.append(dict(label=c['label'],vm=k,trial=name,why=ss.read_text().strip().replace('\n',' ')[:196],status='aborted'))
   continue
  j=js(f);t=j['kill_ns'];lo=max(y['last_tx']for y in j['paths'].values());up=max(y['first_missing_tx']for y in j['paths'].values())
  af=next((y for y in lines(d/'after.jsonl') if y['trial']==name),{})
  hold=af.get('holding') and af.get('trip',0)>af.get('old',0) and 'br-lan'not in af.get('gate','') and 'service_ifaces'in af.get('gate','')
  partial.append(dict(label=c['label'],id=k,trial=name,version=c['variant'],signal_ms=ms(j['signal_done_ns']-t),lower=ms(lo-t),upper=ms(up-t),over=(lo-t>40000000),uncertain=(lo-t<=40000000<up-t),holding=bool(hold),digest=sha(f)))
wr('environment',hardware);wr('incomplete',bad);wr('partial',partial)
print('first failures',[(y['label'],y['trial'],y['why'][:48])for y in bad],len(partial),'partial')
print('valid',len(valid),'VMs',len(vm),len(a),'full samples')
if final:
 assert len(vm)==len(cs)and len(valid)+len([c for c in cs if c['result']!='executed'])==len(cs)
 assert len(set(x['digest'] for x in partial)|set(x['sha256']for x in a))==len(partial)+len(a)
 for item in [q for q in cs if q['result']!='executed']:
  c=vm[item['id']]
  matches=[k for k,b in valid.items()if all(b.get(kw)==c.get(kw)for kw in ('kit','script','ipk','scenario','fw','client','variant'))and b['started']>=c['finished']]
  assert matches,item
  print('repeat matched',c['label'],matches)
 for s,n in dict(matched=12,load5=2,fwproof=2,dualload=1,duallock=1,diaglock=2,diagload=2,diagstress=2,netprobe=2,netfast=2).items():
  assert sum(c['script']==s for c in valid.values())==n,(s,n)
 assert len(valid)==28 and len(a)==460
 assert len(read('scheduler'))==100 and len(read('dual-paths'))==400 and len(read('calibration'))==72
 assert sum(x['version']=='r7'for x in a)==308
 assert all(len([z for z in a if z['version']=='r7'and z['role']==q])==154 for q in ['manager','core'])
 assert all(z['isolated']=='True' and z['clean']=='True'for z in cs)
 assert all(len([z for z in a if z['id']==c['id']])==(20 if c['group']in ['matched','dualload','diagload','load5'] else 16 if c['group']in ('netprobe','netfast') else 8)for c in cs if c['result']=='executed')
 logs=lines(P('vm/logs/vm.jsonl'));launched={z['pid']for z in logs if z['event']=='boot'}
 assert launched=={z['pid']for z in hardware}=={z['pid']for z in logs if z['event']=='exited' and z['rc']==0}
 assert all(z['count']<=8 for z in logs)
 print('verified VM stops',len(launched),'max',max(z['count']for z in logs))
 print('full paired and independent coverage verified')
