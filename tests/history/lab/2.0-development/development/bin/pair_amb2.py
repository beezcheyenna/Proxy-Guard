if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import shlex,traceback
names={'pwxr':'passwall','pwsr':'passwall','pwx':'passwall','pws':'passwall','p2x':'passwall2','p2s':'passwall2','ocr':'openclash','oct':'openclash','nkr':'nikki','nkt':'nikki','hpr':'homeproxy','hpt':'homeproxy'}
NOCLIENT={'setup','discovery','heartbeat_api','set_expiry_precision','profile_cache','standard_install','upgrade','tls_policy','clock_recovery_order','pending_probe_policy'}
HB_CASES=['hb_combined_blocks', 'hb_reload', 'hb_superseded', 'hb_api_scope', 'hb_lock_revoke', 'hb_timeout', 'hb_web_exit_timeout', 'hb_interval', 'hb_critical_state', 'hb_status_cache', 'hb_logs', 'hb_log_rotation', 'hb_log_fifo', 'hb_lock', 'hb_lock_expired', 'hb_api_uuid_rotate', 'hb_offload_software', 'hb_offload_hardware', 'hb_offload_live', 'hb_bridge_filter', 'hb_clock_recovery_order', 'hb_clock_shared_grant', 'hb_schedule', 'hb_clock', 'hb_cross_midnight']
NOCLIENT.update(HB_CASES)
NOCLIENT.add('early_api')
def evidence(g,img=None):
 file=img or (g.w/'evidence.raw')
 if not img:
  with file.open('xb') as f:f.truncate(192*2**20)
  run('mkfs.ext4','-Fq','-m0','-L','PGEVIDENCE',file)
 g.args.extend(['-drive','if=virtio,format=raw,file='+str(file)])
 g.rec['evidence_disk']=str(file)
 return file
def export(g,img):
 data(img)
 dest=g.ev/'evidence';dest.mkdir()
 with (g.ev/'extract.log').open('wb')as f:
  run('debugfs','-R','rdump / '+str(dest),img,stdout=f,stderr=f)
def phase(g,name):
 g.rec.update(phase=name,updated=time.time());save(g.ev/'manifest.json',g.rec);print(now(),name,flush=True)
def step(g,name,cmd,limit=550):
 phase(g,name)
 if name=='test':
  if 'native_set_expiry_precision.py' in cmd:
   import base64
   template=P(os.environ['W'])/'opt/proto/native_set_expiry_precision.py'
   g.rec['tester_sha256']=sha(template)
   payload=base64.b64encode(template.read_bytes()).decode()
   cmd="set -e;echo "+payload+"|base64 -d >/tmp/pg-expiry.py; sha256sum /tmp/pg-expiry.py; "+test_env+cmd.replace('native_set_expiry_precision.py','/tmp/pg-expiry.py')
  else:cmd=test_env+cmd
 rc,s=g.cmd('cd /mnt/pg-test/tests && export PG_TEST_LOGIN=/tmp/pg-latest-login.json PYTHONDONTWRITEBYTECODE=1 && ( '+cmd+' ) > /mnt/pg-evidence/'+name+'.log 2>&1; rc=$?; tail -c 1300 /mnt/pg-evidence/'+name+'.log; exit $rc',limit)
 (g.ev/(name+'.tail')).write_text(s+'\n');print(s[-480:]);g.rec[name+'_rc']=rc
 check(rc==0,'guest failure in '+name+' rc '+str(rc))
def init(g):
 mounts(g,'mount -t ext4 -o ro /dev/vdd /mnt/pg-clients; mount -t ext4 /dev/vde /mnt/pg-evidence')
 g.do('set -e; test -f /etc/pgvm-fixture; test -f /.proxy-guard-test-root; cd /mnt/pg-test; cp runtime-manifest.json /tmp/pg-final-runtime-manifest.json; cp tests/native_client_fixture.py /tmp/pg_latest_fixture.py; cp tests/heartbeat_network_fixture.py /tmp/; umask 077; echo \'{"password":""}\' > /tmp/pg-latest-login.json; cp /tmp/pg-latest-login.json /tmp/pg-browser21-login.json; cat /etc/openwrt_release; uname -r; cat /proc/sys/kernel/random/boot_id; df -h /; ip route; ip -6 route; cat /proc/uptime','identity.txt')
def capture(g):
 g.do('cd /mnt/pg-evidence && mountpoint -q . 2>/dev/null || grep -q " /mnt/pg-evidence " /proc/mounts || exit 2; for f in /tmp/pg-*.json* /tmp/hb-acceptance/results.json /tmp/pg-native-* /tmp/pg-monitor-resume /tmp/pg-early-* /tmp/pg-offline-fixture/*.log /tmp/log/passwall.log /tmp/log/passwall2.log /tmp/openclash.log /tmp/pg-cold-*; do [ -e "$f" ] && cp -r "$f" .; done; mkdir -p runtime; for f in /var/run/proxy-guard/*.json*; do [ -f "$f" ] && cp "$f" runtime/; done; logread >system.log; nft list ruleset > rules.txt; cat /proc/uptime; df -h .; sync','end.txt',60)
def client_install(g,combo,protocol='socks'):
 step(g,'client-deps','sh /mnt/deps/install.sh client',240)
 step(g,'client-install','sh /mnt/pg-clients/install.sh '+combo+' fixture',310)
 if os.environ.get('PG_LAB_ENDPOINT')=='sing-box' and g.rec['test'] in ('schedule_traffic','steady_state'):
  assert combo=='pwx' and protocol=='socks' and g.fw in ('ow24','ow25')
  g.rec['server']='sing-box'
  step(g,'server_package',r'''set -e; cd /mnt/pg-clients; f=$(awk -F '\t' '$1=="sing-box"{print $2}' packages.tsv); expected=$(awk -F '\t' '$1=="sing-box"{print $3}' packages.tsv); test -n "$f"; test "$(sha256sum "packages/$f"|cut -d' ' -f1)" = "$expected"; if command -v apk >/dev/null; then apk --no-network --repositories-file /dev/null --allow-untrusted add "$PWD/packages/$f";else opkg install "$PWD/packages/$f";fi; /usr/bin/sing-box version''',90)

  code='''from pathlib import Path as P
p=P('/tmp/pg_latest_fixture.py')
s=p.read_text()
a=s.index(" (D/'backend.json').write_text")
b=s.index(" peer=bg(",a)
config={"log":{"level":"warn"},"dns":{"servers":[{"type":"hosts","tag":"offline","predefined":{"one.test": "9.9.9.9", "two.test": "9.9.9.10", "api.ipify.org": "9.9.9.9", "api64.ipify.org": "9.9.9.9", "www.cloudflare.com": "9.9.9.9", "www.google.com": "9.9.9.9", "www.gstatic.com": "9.9.9.9", "4.ident.me": "9.9.9.9", "connectivity-check.ubuntu.com": "9.9.9.9", "hb.pghb.app": "9.9.9.9"}}]},"inbounds":[{"type":"socks","listen":"10.88.0.2","listen_port":18080}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"default_domain_resolver":"offline","final":"direct"}}
s=s[:a]+" (D/'backend.json').write_text(json.dumps("+repr(config)+"))\\n proxy=bg(['ip','netns','exec','pgwan','/bin/sh','-c','ulimit -n 65536 || exit 71; exec /usr/bin/sing-box run -c /tmp/pg-offline-fixture/backend.json'],'backend.log')\\n"+s[b:]
compile(s,str(p),'exec')
p.write_text(s)
'''
  step(g,'server', 'python3 -B -c '+shlex.quote('exec('+repr(code)+')'))
 assert protocol in ('socks','vless','vmess','trojan')
 label='' if protocol=='socks' else 'PG_TEST_PROXY_PROTOCOL='+protocol+' '
 g.rec['transport']=protocol
 if 'AMBIGUOUS_CLIENT=1' in test_env:provisioning(g)
 step(g,'client-start',label+'python3 -B -u /tmp/pg_latest_fixture.py configure '+combo,360)
NOCLIENT.add('upgrade102')
def perform(g,test,combo,mode):
 if test=='clock_recovery_order':test='hb_clock_recovery_order'
 client=names[combo]
 if test=='package_replacement':
  if g.fw.startswith('im'):
   step(g,'https_fixture',r'''set -e;   test -e /etc/pgvm-fixture; test -e /.proxy-guard-test-root;   uci show uhttpd | grep -E 'listen_|uhttpd.main=|\.cert=|\.key=' || :;   netstat -lnt|grep -E '(:80 |:443 )' || :;   url=https://127.0.0.1/cgi-bin/proxy-guard-api/status;   check_api_tls() { curl -skS --max-time 5 -o /dev/null -w '%{http_code}' "$url"; };   if ! check_api_tls; then    echo " no local TLS listener, preparing the isolated HTTPS fixture";    umask 077; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -keyout /tmp/pgvm-api.key -out /tmp/pgvm-api.crt -days 3 >/dev/null 2>&1;    uci set uhttpd.main.key=/tmp/pgvm-api.key; uci set uhttpd.main.cert=/tmp/pgvm-api.crt;    uci -q delete uhttpd.main.listen_https || :; uci add_list uhttpd.main.listen_https='127.0.0.1:443';    uci commit uhttpd; /etc/init.d/uhttpd restart; sleep 3; netstat -lnt|grep -E '(:80 |:443 )'; check_api_tls;   fi; echo''',80)
  client_install(g,'pwx')
  step(g,'test','python3 -B -u native_package_replacement.py',940)
  return
 if test=='standard_install':
  if g.fw=='is25':
   step(g,'settle',"""set -e; test ! -e /usr/libexec/proxy-guard; test ! -e /etc/config/proxy_guard; n=0; while [ $n -lt 36 ]; do cat /proc/uptime; if [ -e /etc/config/appfilter ]; then sha256sum /etc/config/appfilter; else echo appfilter-absent; fi; test ! -e /usr/libexec/proxy-guard; n=$((n+1)); sleep 3; done; sync""",155)
  step(g,'prepare','mkdir -p /tmp/pg-pack && cd /mnt/pg-test && cp luci-app-proxy-guard* *.pem /tmp/pg-pack/ && python3 -c \'import json;d=json.load(open("files.json")); g=d["luci-app-proxy-guard"]; g["version"]="2.0.0-1";g["arch"]="x86_64";g["files"]={k.lstrip("/"):v for k,v in g["files"].items()}; json.dump(d,open("/tmp/pg-pack/files.json","w"))\'')
  step(g,'test','python3 -B -u native_standard_install.py /tmp/pg-pack /mnt/pg-evidence/install.json --reinstall-clean',620)
  return
 if test in ('upgrade','upgrade102'):
  if test=='upgrade102':step(g,'preinstall',"if command -v apk >/dev/null;then apk --no-network list --installed luci-app-proxy-guard | grep -F 1.0.2-r1; else opkg status luci-app-proxy-guard | grep -F 1.0.2-1;fi")
  else:step(g,'preinstall','cd /mnt/pg-test/old101 && if command -v apk >/dev/null; then cp *.pem /etc/apk/keys/ && apk --no-network --repositories-file /dev/null add "$PWD"/*.apk; else opkg install "$PWD"/*.ipk; fi',220)
  step(g,'configure','set -e; uci set proxy_guard.main.startup_grace=183; uci set proxy_guard.main.interval=37; uci set proxy_guard.main.diagnostics_interval=575; uci commit proxy_guard; cp /etc/config/proxy_guard /mnt/pg-evidence/before.uci; sha256sum /etc/config/proxy_guard')
  step(g,'upgrade','sh /mnt/pg-test/install.sh',250)
  step(g,'test','set -e; cp /etc/config/proxy_guard /mnt/pg-evidence/after.uci; cmp /mnt/pg-evidence/before.uci /mnt/pg-evidence/after.uci; echo PASS config-preserved; test "$(uci get proxy_guard.main.enabled)" = 0; ubus call proxy_guard status > /mnt/pg-evidence/status.json; python3 -c \'import json;d=json.load(open("/mnt/pg-evidence/status.json"));assert d["enforcement"]=="off";print("PASS off",d.get("version"))\'')
  return
 step(g,'integrity','sh /mnt/pg-test/verify.sh',95)
 if test=='fault_public':
  step(g,'scope','set -e; for item in sources4:10.77.0.2/32 sources6:fd77:88::2/128 local4:10.77.0.0/24 local6:fd77:88::/64; do k=proxy_guard.main.${item%%:*}; uci del "$k"; uci add_list "$k=${item#*:}"; done; uci commit proxy_guard; uci show proxy_guard')
  client_install(g,'pwx')
  step(g,'test','python3 -B -u native_fault_lifecycle.py /mnt/pg-evidence/fault',920)
  return
 if test in ('schedule_traffic','hb_bridge_filter') and g.fw=='ow24':
  step(g,'packet-tools','set -e; mkdir -p /mnt/addon; mount -o ro -t ext4 /dev/vdf /mnt/addon; sh /mnt/addon/install.sh',140)
 if test=='schedule_traffic' and g.fw=='ow25':
  step(g,'packet-tools','set -e; mkdir -p /mnt/addon; mount -o ro -t ext4 /dev/vdf /mnt/addon; cd /mnt/addon; sha256sum -c SHA256SUMS; apk --no-network --repositories-file /dev/null -X /mnt/addon/packages.adb add tcpdump;tcpdump --version',145)
 if test in ('heartbeat_api','early_api') or test in HB_CASES:
  if test=='heartbeat_api' and g.fw.startswith('im'):
   step(g,'boot-wait','''set -e; cat /proc/uptime; while [ "$(cut -d. -f1 /proc/uptime)" -lt 85 ]; do sleep 3; done; cat /proc/uptime''',130)
  if g.fw in ('im25','im24','is24','is25'):
   step(g,'offload_fixture',"""set -e; uci show firewall | grep -i offload || true; nft list flowtables || true; uci set firewall.@defaults[0].flow_offloading=0; uci set firewall.@defaults[0].flow_offloading_hw=0; uci commit firewall; /etc/init.d/firewall restart; uci show firewall | grep -i offload; if nft list ruleset | grep -Eq '^[[:space:]]*flowtable '; then exit 7; fi""",80)
  step(g,'nikki','set -e; sh /mnt/deps/install.sh client; sh /mnt/pg-clients/install.sh nkr fixture; mkdir -p /etc/nikki/run; test -e /etc/nikki/run/config.yaml || echo "{}" > /etc/nikki/run/config.yaml; test -x /usr/bin/mihomo || ln -s /usr/libexec/mihomo /usr/bin/mihomo; /usr/bin/mihomo -v',290)
 if test in ('heartbeat_api','early_api') and g.fw.startswith('im'):
  step(g,'https_fixture',r'''set -e;   test -e /etc/pgvm-fixture; test -e /.proxy-guard-test-root;   uci show uhttpd | grep -E 'listen_|uhttpd.main=|\.cert=|\.key=' || :;   netstat -lnt|grep -E '(:80 |:443 )' || :;   url=https://127.0.0.1/cgi-bin/proxy-guard-api/status;   check_api_tls() { curl -skS --max-time 5 -o /dev/null -w '%{http_code}' "$url"; };   if ! check_api_tls; then    echo " no local TLS listener, preparing the isolated HTTPS fixture";    umask 077; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -keyout /tmp/pgvm-api.key -out /tmp/pgvm-api.crt -days 3 >/dev/null 2>&1;    uci set uhttpd.main.key=/tmp/pgvm-api.key; uci set uhttpd.main.cert=/tmp/pgvm-api.crt;    uci -q delete uhttpd.main.listen_https || :; uci add_list uhttpd.main.listen_https='127.0.0.1:443';    uci commit uhttpd; /etc/init.d/uhttpd restart; sleep 3; netstat -lnt|grep -E '(:80 |:443 )'; check_api_tls;   fi; echo''',80)
  step(g,'test','''( i=0; while [ "$i" -lt 45 ]; do cat /proc/uptime; for flag in stopped removing; do test ! -e /var/run/proxy-guard/$flag || echo $flag; done; ubus -t 2 call service list '{"name":"proxy-guard"}' | grep -E 'running|pid|exit_code'; ls /etc/proxy-guard/setup/; i=$((i+1)); sleep 2; done ) > /mnt/pg-evidence/lifecycle.log 2>&1 & observer=$!; python3 -B -u native_heartbeat_api.py; code=$?; wait "$observer"; exit "$code" ''',2500)
  return
 if test in HB_CASES:
  extra='PG_TEST_API_SCOPE_NOTICE=1 ' if test=='hb_api_scope' else ''
  step(g,'test',extra+'PG_TEST_STABILITY='+test[3:]+' python3 -B -u native_heartbeat_api.py',960)
  return
 workload=os.environ.get("PG_LAB_CAPACITY","") if test=='schedule_traffic' else ""
 if workload:
  assert workload in ("control","raised","disabled","track")
  if workload in ("raised","disabled"):
   old="'pgwan','/usr/bin/xray','run','-config'"
   new="'pgwan','/bin/sh','-c','ulimit -n 65536 || exit 71; exec /usr/bin/xray run -config /tmp/pg-offline-fixture/backend.json','unused','run','-config'"
   code="from pathlib import Path; p=Path('/tmp/pg_latest_fixture.py');s=p.read_text();assert s.count("+repr(old)+")==1;p.write_text(s.replace("+repr(old)+","+repr(new)+"))"
   edit="python3 -B -c "+shlex.quote(code)
   step(g,'external_endpoint',edit+" && grep -F 'ulimit -n 65536' /tmp/pg_latest_fixture.py")
 if test not in NOCLIENT:client_install(g,combo,os.environ.get('PG_WIRE_TRANSPORT','socks')if workload else 'socks')
 if test=='schedule_traffic':
  if workload:
   code="import time,pathlib; P=pathlib.Path; exec("+repr("""for _ in range(200):
 for p in P('/proc').glob('[0-9]*'):
  try:
   if (p/'comm').read_text().strip().lower() in ('xray','sing-box'):
    print(round(time.monotonic(),2),p.name,len(list((p/'fd').iterdir())),next(l for l in (p/'limits').read_text().splitlines() if 'open files' in l).split()[3:5], 'remote' if 'backend.json' in (p/'cmdline').read_text() else 'proxy',flush=True)
  except OSError:pass
 time.sleep(1)""")+")"
   ctl="PG_TEST_COMPARE_MODE=disabled " if workload in ('control','disabled') else ""
   cmd="python3 -B -u -c "+shlex.quote(code)+" > /mnt/pg-evidence/limits.log 2>&1 & child=$!; "+ctl+"PG_TEST_FIXED=1 python3 -Bu native_schedule_traffic.py; v=$?; kill $child; wait $child; exit $v"
   g.rec['workload']=workload
   pace=os.environ.get('PG_PACE','1')
   assert pace in ['1','4']
   g.rec['pace']=int(pace)
   cmd='export PG_TEST_TRAFFIC_PACE='+pace+'; '+cmd
   if os.environ.get('PG_CAPTURE_UDP')=='1':
    cmd="tcpdump -n -i pgwan0 -B 8192 -s 168 -w /mnt/pg-evidence/proxy.pcap 'udp and host 10.88.0.2' 2> /mnt/pg-evidence/proxy-trace.log & trace=$!; "+cmd.replace('kill $child;', 'kill -INT $trace; wait $trace; kill $child;')
   step(g,'test',cmd,680)
  else:step(g,'test','PG_TEST_FIXED=1 python3 -Bu native_schedule_traffic.py',680)
  return
 if test=='udp_detail':
  step(g,'test','set -e; mkdir -p /mnt/udp-check; mount -o ro -t ext4 /dev/vdf /mnt/udp-check; python3 -B -u /mnt/udp-check/udp.py '+client,720)
  return
 if test in ('fault_lifecycle','clock_fault','procd_budget','policy_generation','exit_fallback'):
  step(g,'scope','set -e; for item in sources4:10.77.0.2/32 sources6:fd77:88::2/128 local4:10.77.0.0/24 local6:fd77:88::/64; do k=proxy_guard.main.${item%%:*}; uci del "$k"; uci add_list "$k=${item#*:}"; done; uci set proxy_guard.main.check_mode=web; uci set proxy_guard.main.mode=guard; uci set proxy_guard.main.proxy_client=passwall; uci set proxy_guard.main.startup_grace=0; uci set proxy_guard.main.exit_provider=text; uci commit proxy_guard; uci show proxy_guard')
 if test in ('monitor_resume','procd_budget'):
  step(g,'active','python3 -B -u native_log_recovery_setup.py '+client+' /mnt/pg-evidence/setup')
 if test in ('diagnostics_save_continuity','fast_heartbeat_snapshot'):
  step(g,'profile','ucode /usr/lib/proxy-guard/inspect-client.uc '+client+' > /mnt/pg-evidence/client-profile.json')
 if test in ('fast_heartbeat_snapshot','diagnostics_save_continuity'):
  suffix=(' --expect retained' if mode=='continuity' else '') if test=='fast_heartbeat_snapshot' else ''
  args=mode+suffix if test=='fast_heartbeat_snapshot' else '--expect retained --verify-exit-change --prove-pending'
  step(g,'test','python3 -B -u native_'+test+'.py '+args,1080)
  return
 args={'client_pair':combo+' '+client,'client_guard':combo+' '+client,'steady_state':'/mnt/pg-evidence/steady 1200','scope_matrix':client,'monitor_resume':client,'diagnostic_binding':client,'exit_fallback':client+' /mnt/pg-evidence/exit','cold_prepare':client+' /mnt/pg-evidence/preboot','fault_lifecycle':'/mnt/pg-evidence/fault','fast_watch_fault':'/mnt/pg-evidence/fault','clock_fault':'/mnt/pg-evidence/fault','procd_budget':'/mnt/pg-evidence/procd'}
 script='native_'+test+'.py'
 check((P(os.environ['W'])/'src/tests'/script).is_file(),'test file missing')
 step(g,'test',('PG_TEST_UNINSTALL_WIRE=1 PG_APP=passwall ' if test=='active_uninstall' else '')+'PG_TEST_CHECK_MODE='+mode+' python3 -B -u '+script+' '+args.get(test,''),{'steady_state':1840,'client_pair':3100,'heartbeat_api':2400,'client_guard':1450}.get(test,900))
choices={"product_precision":["set_expiry_precision","SET_EXPIRY_PRODUCT=1"],"ambiguous":["diagnostic_binding","AMBIGUOUS_CLIENT=1"],"schedule_api":["schedule_client","SCHEDULE_API=1"],"schedule_outage":["schedule_client","SCHEDULE_OUTAGE=1"],"official_watch":["fast_watch_fault","OFFICIAL_OBSERVATION_PROOF=1"],"official_expiry":["fast_watch_fault","OFFICIAL_EXPIRY_PROOF=1"],"official_recover":["fast_watch_fault","OFFICIAL_RECOVERY_PROOF=1"],"recover_wire":["client_guard","RECOVERY_WITNESS=1"],"tls_timing":["tls_policy","TLS_STAGE_TRACE=1 TLS_TIMING_TRACE=1"],"tls_header":["tls_policy","TLS_STAGE_TRACE=1 TLS_RESPONSE_HEADERS=1"],"tls_pair":["tls_policy","TLS_MATCHED_DIAL=1 TLS_STAGE_TRACE=1"],"tls_trace":["tls_policy","TLS_STAGE_TRACE=1 TLS_TIMEOUT=4"],"exit_short":["exit_fallback","EXIT_FIXTURE_TIMEOUT=2"],"log_udp":["log_gap","UDP_EVIDENCE=1"],"log_missing":["log_gap","LOG_VARIANT=missing"],"log_stopped_then_missing":["log_gap","LOG_VARIANT=stopped_then_missing"],"log_rules_partial":["log_gap","LOG_VARIANT=rules_partial"],"log_rules_unavailable":["log_gap","LOG_VARIANT=rules_unavailable"],"log_nkt":["log_gap","LOG_VARIANT=missing LOG_CLIENT=nikki LOG_TUN=1"],"log_nkr":["log_gap","LOG_VARIANT=missing LOG_CLIENT=nikki LOG_TUN=0"],"log_hpt":["log_gap","LOG_VARIANT=missing LOG_CLIENT=homeproxy LOG_TUN=1"],"log_hpr":["log_gap","LOG_VARIANT=missing LOG_CLIENT=homeproxy LOG_TUN=0"],"control_precision":["set_expiry_precision",""]}
def execute(fw,variant,combo='pwx',mode='public'):
 global test_env,provisioning
 if variant=='ambiguous':
  # Install precisely the offline dependencies, leave the second client for the test.
  def provisioning(guest):
   step(guest,'second-deps',"python3 -B -c "+shlex.quote("import subprocess;subprocess.run(['/bin/sh','-c',"+repr("""set -eu
test ! -e /etc/config/passwall2
test -f /etc/config/passwall
test -e /.proxy-guard-test-root
cd /mnt/pg-clients/packages
if command -v apk >/dev/null; then
 set -- geoview-*.apk v2ray-geoip-*.apk v2ray-geosite-*.apk
 test "$#" = 3
 apk --no-network --repositories-file /dev/null --allow-untrusted add "$@"
else
 set -- geoview_*.ipk v2ray-geoip_*.ipk v2ray-geosite_*.ipk
 test "$#" = 3
 opkg install "$@"
fi
sha256sum "$@"
test ! -e /etc/config/passwall2
test ! -e /etc/init.d/passwall2""")+ "],check=True)"),150)
 test,flags=choices[variant]
 test_env=''.join('PG_TEST_'+v+' 'for v in flags.split())
 assert fw in FW and combo in names and re.fullmatch('[a-z_0-9]+',test) and (mode in ('public','web') or test=='fast_heartbeat_snapshot' and mode in ('continuity','missing','busy','revoked','policy'))
 check((PREP/(fw+'-probe.json')).exists(),'firmware not signed off')
 role=variant+('' if test in NOCLIENT else '-'+combo)+('-'+mode if test in ('client_guard','cold_prepare','fast_heartbeat_snapshot') else '')
 g=Guest(fw,role,((P(os.environ['VROOT'])/'prepared') if test in ('upgrade','standard_install','upgrade102','package_replacement') else PREP)/(fw+('-deps.qcow2' if test in ('upgrade','standard_install','package_replacement') else '-guard.qcow2')),media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='runs')
 g.rec.update(test=variant,original=test,options=test_env,combo=combo if test not in NOCLIENT else None,mode=mode)
 img=evidence(g)
 if test=='udp_detail':
  addon=P(os.environ['VROOT'])/'base/udp-check.raw';data(addon);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
 if test in ('schedule_traffic','hb_bridge_filter') and fw=='ow24':
  addon=D/'feeds'/('bridge-ow24.raw' if test=='hb_bridge_filter' else 'addon-ow24.raw');data(addon);g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
 try:
  if test=='schedule_traffic' and fw=='ow25':
   addon=P(os.environ['W'])/'opt/ow25-cap/cap.raw';data(addon)
   g.rec['packet_tools']=sha(addon)
   g.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={addon}'])
  phase(g,'boot');g.boot();init(g);perform(g,test,combo,mode)
  g.rec['ok']=True
 except BaseException as e:
  g.rec.update(error=str(e),failure_phase=g.rec['phase']);traceback.print_exc()
 finally:
  try:capture(g)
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
 sys.exit(0 if g.rec['ok'] else 1)
