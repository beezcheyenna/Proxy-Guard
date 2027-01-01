if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import traceback
action=sys.argv[2]
def additional(g,test,combo,mode):
 client=names[combo]
 assert (P(os.environ['W'])/'build'/('src-'+os.environ['tag'])/'tests').is_dir()
 if test.startswith('precise_'):
  import case
  env={'precise_web':'PG_TEST_MODE_ONLY=1','precise_api':'PG_TEST_API_AUTH_TAIL=1','precise_diagnostics':'PG_TEST_DIAGNOSTICS_TAIL=1 PG_TEST_NEW_ONLY=1','precise_retry':'PG_TEST_STABILITY=timeout'}[test]
  def timed(vm,key,cmd,limit=550):
   if key=='test':
    assert cmd=='PG_TEST_STABILITY=timeout python3 -B -u native_heartbeat_api.py'
    cmd=env+' python3 -Bu native_heartbeat_targeted_retest.py'
    limit=2050
   return step(vm,key,cmd,limit)
  g.rec['targeted']=env
  case.step=timed
  try:case.perform(g,'hb_timeout',combo,mode)
  finally:case.step=step
  return
 if test=='protocol_matrix':
  import case
  def install(vm,key,cmd,limit=550):return step(vm,'installation'if key=='test'else key,cmd,limit)
  case.step=install
  try:case.perform(g,'standard_install',combo,mode)
  finally:case.step=step
 step(g,'integrity','sh /mnt/pg-test/verify.sh',120)
 if test.startswith('client_') or test.startswith('wire_') or test=='observed_pair':
  wire=test.removeprefix('wire_') if test.startswith('wire_')else'socks'
  assert wire=='trojan'
  def task(code):
   import gzip,base64
   return 'echo '+base64.b64encode(gzip.compress(code.encode())).decode()+' |base64 -d |gzip -dc |python3 -B -'
  if os.environ.get('tag') in ('v12','v13','v14'):
   g.rec['pinned_fixture']='stock'
   step(g,"prep-fixture",task("from pathlib import Path as P\nassert P('/.proxy-guard-test-root').exists()\nf=P('/tmp/pg_latest_fixture.py');s=f.read_text()\nassert s.count('pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(')==1\nassert 'passwall.fixture.tls_pinSHA256' in s\ncompile(s,str(f),'exec')\nprint('PASS current fixture pins the certificate')"))
  else:
   step(g,"prep-fixture",task("from pathlib import Path as P\nassert P('/.proxy-guard-test-root').exists()\nf=P('/tmp/pg_latest_fixture.py');s=f.read_text()\na=\"    values.update({'passwall.fixture.password':spec['id'],'passwall.fixture.tls':'1',\"\nassert s.count(a)==1\nb=\"\"\"    import ssl,hashlib\n    pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert((D/'cert.pem').read_text())).hexdigest().upper()\n    values['passwall.fixture.tls_pinSHA256']=pin\n    print('INFO private Trojan certificate SHA256',pin,flush=True)\n\"\"\"\ns=s.replace(a,b+a)\ncompile(s,str(f),'exec')\nf.write_text(s)"))
  client_install(g,combo,wire)
  step(g,"probe-tls",task("from pathlib import Path as P\nimport json,sys,subprocess\nD=P('/tmp/pg-offline-fixture')\nassert (D/'wire-protocol.json').exists() and P('/.proxy-guard-test-root').exists()\ndef cli(*cmd):\n try:\n  got=subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=6)\n  print(cmd[0:2],got.returncode,(got.stdout+got.stderr)[:310].strip())\n except Exception as ex:print(cmd[0:2],str(ex)[:133])\nspec=json.loads((D/'wire-protocol.json').read_text())\nfor path in P('/tmp/etc/passwall').rglob('*.json'):\n try:r=json.loads(path.read_text())\n except ValueError:continue\n if not isinstance(r,dict):continue\n for out in r.get('outbounds',[]):\n  if out.get('protocol')!='trojan':continue\n  srv=out.get('settings',{}).get('servers',[{}])[0] or out.get('settings',{})\n  print('SETTINGS KEYS',sorted(srv.keys()),'CLIENT:',path)\n  st=out.get('streamSettings',{})\n  tls=st.get('tlsSettings') or {}\n  import ssl,hashlib\n  assert tls['pinnedPeerCertSha256']==hashlib.sha256(ssl.PEM_cert_to_DER_cert((D/'cert.pem').read_text())).hexdigest().upper()\n  print('PASS unique private certificate bound to Trojan client')\n  print(path.name,srv.get('address'),srv.get('port'),str(srv.get('password'))==spec['id'],st.get('security'),st.get('network'),{k:tls.get(k)for k in ('serverName','verifyPeerCertByName','allowInsecure','fingerprint','alpn','disableSystemRoot')},list(tls.keys()))\nprint('CA installed', (D/'cert.pem').read_bytes() in P('/etc/ssl/certs/ca-certificates.crt').read_bytes())\ncli('openssl','verify','-CAfile','/etc/ssl/certs/ca-certificates.crt','-purpose','sslserver','-verify_hostname','one.test',str(D/'cert.pem'))\ncli('openssl','s_client','-connect','10.88.0.2:18103','-servername','one.test','-verify_hostname','one.test','-verify_return_error','-brief')\ncli('curl','--silent','-S','--max-time','5','-o','/dev/null','-w','response %{http_code}','--socks5-hostname','127.0.0.1:1070','https://one.test')\nimport time;time.sleep(.45)\nfor f in list(P('/tmp/etc/passwall').rglob('*.log'))+list(P('/tmp').glob('*xray*log'))+[D/'backend.log']+list(P('/tmp/log').glob('*passwall*')):\n if not f.is_file() or f.stat().st_size>200000: continue\n print('LOGNAME',f,f.stat().st_size)\n for l in f.read_text(errors='replace').splitlines()[-20:]:\n  if any(a in l.lower() for a in ('error','failed','handshake','certificate','rejected','invalid','warn')):print(f.name,l[-260:].replace(spec['id'],'REDACTED'))"))
  target=test if test.startswith('client_') else 'client_guard' if wire!='socks'else'client_pair'
  script='native_'+target+'.py'
  assert (P(os.environ['W'])/'build'/('src-'+os.environ['tag'])/'tests'/script).is_file()
  env='PG_TEST_CHECK_MODE='+mode+' '
  if test=='client_restart_timeout_control':env+='PG_TEST_PUBLIC_TIMEOUT=3 '
  if test in ('client_official_observation','observed_pair'):
   env+='PG_TEST_OFFICIAL_OBSERVATION=bounded '
  if test in ('client_web_prefix','observed_pair'):
   env+='PG_TEST_WEB_COVERAGE=initial-fault-recovery PG_TEST_WEB_PLAN_SHA256=c78a9ca73237a984d88075e9418112351ce7d8e8cfc55bcfb23f1f4bc57343a3 '
  step(g,'test',env+'python3 -Bu '+script+' '+combo+' '+client,3400 if test=='observed_pair' else 1800)
  return
 step(g,'mount-extra','set -e;mkdir -p /mnt/pg-protocol;mount -t ext4 -o ro /dev/vdf /mnt/pg-protocol; cd /mnt/pg-protocol;sha256sum -c SHA256SUMS')
 if test in ('delay_boundary','monitor_snapshot'):
  setup="""from pathlib import Path as P
f=P('/tmp/pg_latest_fixture.py');s=f.read_text()
needle='  def do_GET(self):'
assert s.count(needle)==1
s=s.replace(needle,needle+'\\n   if self.headers.get("Host")=="www.gstatic.com":time.sleep(.42)')
compile(s,str(f),'exec');f.write_text(s)"""
  if g.rec.get('addon','').startswith('late'):
   step(g,'boundary-exact','set -e;cp /mnt/pg-protocol/native_client_fixture.py /tmp/pg_latest_fixture.py;sha256sum /tmp/pg_latest_fixture.py /mnt/pg-protocol/native_delay_boundary.py /mnt/pg-protocol/native_monitor_snapshot.py')
  else:step(g,'offline-timing','python3 -Bc '+shlex.quote('exec('+repr(setup)+')'))
  client_install(g,combo)
  step(g,'test','python3 -Bu /mnt/pg-protocol/native_'+test+'.py /mnt/pg-protocol/old09/proxy-guard/worker.lua /usr/lib/proxy-guard/worker.lua',550)
 elif test.startswith('interval_'):
  trial=test.split('_',1)[1];assert trial in ('check','steady','commit','replace','renew')
  step(g,'test','set -e;mkdir /tmp/interval;ln -s /mnt/pg-protocol/echo /tmp/interval/echo; mount -o bind /tmp/interval /mnt/pg-test;cd /mnt/pg-protocol;python3 -Bu interval_kernel_lab.py '+trial,165)
 else:
  from extra_cases import special
  special(g,test,combo,mode)
def execute(fw,test,combo='pwx',mode='public'):
 assert fw in FW and combo in names and re.fullmatch('[a-z_0-9]+',test) and mode in ('public','web')
 role=test+'-'+combo+'-'+mode
 assert (PREP/(fw+'-probe.json')).exists()
 base=(P(os.environ['VROOT'])/'prepared'/(fw+'-deps.qcow2')) if test=='protocol_matrix'else PREP/(fw+'-guard.qcow2')
 g=Guest(fw,role,base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1536,bucket='runs')
 g.rec.update(test=test,combo=combo,mode=mode,extended=True)
 img=evidence(g)
 attached=not (test.startswith(('client_','wire_','precise_'))or test=='observed_pair')
 if attached:
  supplement=os.environ['PG_SUPP']
  if test=='native016_vm' and supplement=='legacy2':supplement='legacy3'
  addon=P(os.environ['W'])/'opt/proto'/('extra-'+supplement+'.raw');data(addon);g.rec['addon']=supplement
  g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
  g.rec['extra_sha']=sha(addon)
 try:
  phase(g,'boot');g.boot();init(g);additional(g,test,combo,mode)
  g.rec['ok']=True
 except BaseException as e:
  g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:
   capture(g)
   g.do('cd /mnt/pg-evidence; test -d /root/pg-acceptance && cp -a /root/pg-acceptance ./;for d in /tmp/pg-delay-boundary-regression /tmp/pg-monitor-snapshot-regression;do if [ -d "$d" ];then cp -a "$d" .;fi;done;sync')
  except BaseException as e:g.rec['capture_error']=str(e)
  g.stop()
  try:export(g,img)
  except Exception as e:g.rec['export_error']=str(e)
  g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
 print(g.id,g.rec['ok'],g.rec.get('error',''))
 return g
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 g=execute(*sys.argv[1:])
 sys.exit(0 if g.rec['ok']else 1)
