if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import json
assert P.cwd()==P(os.environ['W']) and O==P.cwd()/'artifacts/v14'
assert sha(O/'gnu17-set/SHA256SUMS')=='4bbbafc882c5e90b20ce3327df6d61f5a3353dc0746f895a1fac8e0e3f4bc0dd'
def once(on,idx):
 fw='ow25'
 tag='loaded'if on else 'plain'
 base=PREP/'ow25-guard.qcow2' if on else P(os.environ['VROOT'])/'prepared/ow25-deps.qcow2'
 g=Guest(fw,'rpcphase-'+tag+'-'+str(idx),base,media(fw)+[(D/'clients'/'client-stage-ow25.raw').resolve()],cpu=2,mem=1536,bucket='runs')
 g.rec.update(test='rpcphase23',guard_installed=on,replicate=idx,client='pwx',source_disk=base.name)
 img=evidence(g)
 def tick(stage):
  g.rec.setdefault('timing',{})[stage]=time.time()
  g.do('echo '+stage+';cat /proc/uptime;pidof rpcd || true;ubus list session | grep -Fx session || echo missing','service-'+stage+'.txt',20)
 try:
  phase(g,'boot');g.boot();init(g)
  if on:
   step(g,'integrity','sh /mnt/pg-test/verify.sh',120)
  else:
   step(g,'absent','set -e; test ! -e /etc/init.d/proxy-guard; test ! -e /usr/lib/proxy-guard; if apk info -e luci-app-proxy-guard >/dev/null 2>&1; then exit 1; fi; echo verified-no-guard',50)
  tick('before')
  step(g,'client-deps','sh /mnt/deps/install.sh client',240)
  tick('dependencies')
  step(g,'client-install','sh /mnt/pg-clients/install.sh pwx fixture',310)
  tick('installed')
  step(g,'available','set -e; sleep 6; apk info -e luci-app-passwall; apk info -e xray-core; pidof rpcd; ubus list session |grep -Fx session; cat /proc/uptime',50)
  tick('available')
  g.rec['ok']=True
 except BaseException as e:
  g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:capture(g)
  except BaseException as e:g.rec['capture_error']=str(e)
  g.stop()
  try:export(g,img)
  except Exception as e:g.rec['export_error']=str(e)
  system=g.ev/'evidence/system.log'
  x=system.read_text(errors='replace')if system.exists() else ''
  g.rec.update(phase='finished',rpcd_faults=len(re.findall(r'rpcd\[\d+\]: segfault',x)),kernel_faults=len(re.findall('segfault at |general protection fault|kernel panic|uncaught exception|BUG:|Assertion failed',x,re.I)))
  save(g.ev/'manifest.json',g.rec)
 print('RESULT',g.id,g.rec['ok'],g.rec.get('error',''),g.rec['rpcd_faults'],flush=True)
 return g.rec['ok']and not g.rec['kernel_faults']and g.rec.get('powered_off')and g.rec.get('stopped')and not g.rec.get('capture_error')and not g.rec.get('export_error')and g.rec.get('status')==0
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 a,b=map(int,sys.argv[1:]);assert 1<=a<=b<=20
 ok=[]
 for idx in range(a,b+1):
  for on in ([False,True]if idx%2 else [True,False]):ok.append(once(on,idx))
 print('paired',sum(ok),'of',len(ok))
 sys.exit(0 if all(ok)else 1)
