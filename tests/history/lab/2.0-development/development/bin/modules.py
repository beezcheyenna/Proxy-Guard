if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
fw=sys.argv[1]
g=Guest(fw,'modules',PREP/(fw+'-guard.qcow2'),media(fw),bucket='runs')
try:
 g.boot();mounts(g);g.do("for i in $(seq 1 30); do [ -s /var/run/proxy-guard/worker-health.json ] && [ -s /var/run/proxy-guard/heartbeat-health.json ] && [ -s /var/run/proxy-guard/supervision.json ] && exit 0; sleep 1; done; exit 1")
 print(g.do('set -e; /usr/libexec/proxy-guard-core check; cat /proc/uptime; for role in daemon supervisor heartbeat_watch fast_watch; do pid=$(cat /var/run/proxy-guard/$role.pid); test -f /proc/$pid/stat; tr "\\000" " " < /proc/$pid/cmdline; echo; done; ubus call proxy_guard status | grep -E "enforcement|version"; cat /var/run/proxy-guard/worker-health.json; echo', 'roles.txt'))
 print(g.do("set -e; export PG_SOURCE=/mnt/pg-test; cd /mnt/pg-test; sh tests/native_modules.sh;",'units.log',130))
 g.do('set -e; test -f /etc/pgvm-fixture; cd /mnt/pg-test/tests; for t in client_adapters_test.uc passwall2_verdict_test.uc passwall_lock_test.uc passwall_proof_test.uc passwall_redirect_test.uc passwall_runtime_profile_test.uc passwall_verdict_test.uc;do ucode "$t" || exit 1;done','more-ucode.log',150)
 g.rec['ok']=True
finally:
 log=g.do('logread | tail -250;cat /var/run/proxy-guard/worker-health.json;echo;cat /var/run/proxy-guard/heartbeat-health.json;echo;cat /var/run/proxy-guard/supervision.json;echo','system.log')
 if re.search(r'segfault|general protection fault|BUG:|Assertion failed|uncaught exception',log,re.I):g.rec['ok']=False
 g.stop()
print(g.rec['ok']);assert g.rec['ok']
