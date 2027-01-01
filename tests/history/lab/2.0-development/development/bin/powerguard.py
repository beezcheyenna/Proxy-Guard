if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw,role,combo,mode=sys.argv[1:]
assert fw in ['ow24','ow25'] and role=='powerguard' and combo=='p2s' and mode=='web'
volumes=media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()]
ad=P(os.environ['W'])/'opt/proto'/('extra-'+os.environ['PG_SUPP']+'.raw')
data(ad)
def mk(label,disk,prior=None):
 g=Guest(fw,label,disk,volumes,cpu=2,mem=1280,bucket='runs')
 g.rec.update(test=role,combo=combo,mode=mode,server='sing-box',supp_sha=sha(ad))
 img=evidence(g,prior);g.args.extend(['-drive',f'if=virtio,format=raw,file={ad},readonly=on'])
 return g,img
def mount(g):
 step(g,'supp','set -e; mkdir -p /mnt/pg-power;mount -o ro /dev/vdf /mnt/pg-power;cd /mnt/pg-power;sha256sum -c SHA256SUMS')
g,img=mk(role+'-initial',PREP/(fw+'-guard.qcow2'))
try:
 phase(g,'boot');g.boot();init(g);mount(g)
 step(g,'integrity','sh /mnt/pg-test/verify.sh',115)
 step(g,'client-deps','sh /mnt/deps/install.sh client',240)
 step(g,'client-install','sh /mnt/pg-clients/install.sh '+combo+' fixture',310)
 code='''from pathlib import Path as P
p=P('/tmp/pg_latest_fixture.py')
s=p.read_text()
a=s.index(" (D/'backend.json').write_text")
b=s.index(" peer=bg(",a)
config={"log":{"level":"warn"},"dns":{"servers":[{"type":"hosts","tag":"offline","predefined":{"one.test": "9.9.9.9", "two.test": "9.9.9.10", "api.ipify.org": "9.9.9.9", "api64.ipify.org": "9.9.9.9", "www.cloudflare.com": "9.9.9.9", "www.google.com": "9.9.9.9", "www.gstatic.com": "9.9.9.9", "4.ident.me": "9.9.9.9", "connectivity-check.ubuntu.com": "9.9.9.9", "hb.pghb.app": "9.9.9.9"}}]},"inbounds":[{"type":"socks","listen":"10.88.0.2","listen_port":18080}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"default_domain_resolver":"offline","final":"direct"}}
s=s[:a]+" (D/'backend.json').write_text(json.dumps("+repr(config)+"))\\n proxy=bg(['ip','netns','exec','pgwan','/bin/sh','-c','ulimit -n 65536 || exit 71; exec /usr/bin/sing-box run -c /tmp/pg-offline-fixture/backend.json'],'backend.log')\\n"+s[b:]
s=s.replace("   self.send_response(code)", "   if self.headers.get('Host')=='one.test' and Path('/tmp/pgboot-bad').exists():code,body=503,b''\\n   if self.headers.get('Host') in ['one.test','two.test']:\\n    with Path('/tmp/pgboot-requests').open('a') as f: f.write(json.dumps([time.monotonic(),self.headers.get('Host'),code])+chr(10))\\n   self.send_response(code)")
compile(s,str(p),'exec')
p.write_text(s)
'''
 step(g,'server', 'python3 -B -c '+shlex.quote('exec('+repr(code)+')'))
 step(g,'client-start','python3 -B -u /tmp/pg_latest_fixture.py configure p2s',360)
 step(g,'powerprepare','set -e; uci set passwall2.@global_delay[0].start_daemon=0;uci commit passwall2;PYTHONPATH=/mnt/pg-test/tests PG_TEST_CHECK_MODE=web python3 -Bu /mnt/pg-power/power_prepare.py passwall2 /mnt/pg-evidence/preboot;grep -F "pgboot-bad" /usr/share/pg-lab-boot/fixture.py;grep -F sing-box /usr/share/pg-lab-boot/early.py;cat /proc/sys/kernel/random/boot_id >/mnt/pg-evidence/preboot/boot_id',405)
 g.do('set -e;test -s /mnt/pg-evidence/preboot/complete.json;test -e /mnt/pg-evidence/reboot-required;sync;umount /mnt/pg-evidence;sync;cat /proc/sys/kernel/random/boot_id','prior-boot.txt')
 phase(g,'abrupt-power-loss')
 g.qmp('quit');g.proc.wait(15)
 g.rec.update(ok=True,intentional_hard_stop=True)
except Exception as e:
 g.rec['error']=str(e)
 raise
finally:
 g.stop()
 if not g.rec.get('ok'):export(g,img)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['status']==0 and not g.rec.get('powered_off')
run('qemu-img','check','-q',g.disk)
g.disk.chmod(0o400)
first=g
g,img=mk(role+'-'+combo+'-'+mode,first.disk,img)
g.rec.update(test=role,prior=first.id,combo=combo,mode=mode,prior_sha=sha(first.disk))
assert '-nic' in g.args and 'none'==g.args[g.args.index('-nic')+1] and g.args[g.args.index('-netdev')+1]=='stream,id=private,server=on,addr.type=unix,addr.path=lan.sock'
isolated="""set -e;test -e /etc/pgvm-fixture;test -e /.proxy-guard-test-root;test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01
ip netns list;ip -4 route;ip -6 route;cat /proc/sys/kernel/random/boot_id
if ip -4 route show default|grep -Ev '^default via 10[.]88[.]0[.]2 dev pgwan0( |$)';then exit 2;fi
if ip -6 route show default|grep -Ev ' dev pgwan0( |$)';then exit 2;fi"""
try:
 phase(g,'boot');g.boot()
 g.do((isolated+"""
mkdir -p /mnt/pg-test /mnt/deps /mnt/pg-clients /mnt/pg-evidence
mount -o ro /dev/vdb /mnt/pg-test
mount -o ro /dev/vdc /mnt/deps
mount -o ro /dev/vdd /mnt/pg-clients
mount /dev/vde /mnt/pg-evidence
test -f /mnt/pg-evidence/reboot-required""").replace("\n","; "),'prior.txt')
 mount(g)
 step(g,'test','python3 -Bu /mnt/pg-power/power_accept.py /mnt/pg-evidence/postboot',790)
 g.do(isolated.replace('\n','; ')+'; python3 -B /mnt/pg-test/check.py','final.txt')
 g.rec['ok']=True
except BaseException as e:
 g.rec.update(error=str(e));traceback.print_exc()
finally:
 try:capture(g)
 except BaseException as e:g.rec['capture_error']=str(e)
 g.stop();export(g,img)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
assert json.load((g.ev/'evidence/postboot/complete.json').open())['ok']
run('qemu-img','check','-q',g.disk)
phase(g,'verified');print(g.id,g.rec['ok'])
