# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
# Firmware diagnostics only. No upgrade result is inferred from this check.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')
if __name__ != '__main__':
    raise SystemExit('This historical entry point must not be imported.')
from pathlib import Path as _Path
import os as _os
_lab_root = _Path(_os.environ.get('PG_LAB_ROOT', ''))
_work = _Path(__file__).resolve().parent
if (not _lab_root.is_absolute() or str(_lab_root) == '/' or _lab_root.resolve() != _lab_root
        or not __import__('re').fullmatch(r'/[a-zA-Z0-9_./-]+', str(_lab_root))
        or not (_lab_root / '.proxy-guard-test-root').is_file()
        or _work != _lab_root / 'projects' / 'direct-upgrade'):
    raise SystemExit('Use a marked, disconnected lab with a separate direct-upgrade work directory.')
from runtime8 import *
from concurrent.futures import ThreadPoolExecutor
def inspect(fw):
 os.environ.update(CAP7='8',GROUP7='direct-web-check')
 with Case(fw,'none','webcheck') as c:
  kit=c.tmp/'kit.raw';image(kit,8)
  g=Machine(c,fw,base(fw),[kit]);g.boot()
  cmd='''set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)";test ! -e /etc/config/proxy_guard; cat /etc/openwrt_release; cat /proc/uptime; (uci show uhttpd | grep -E "listen|cert=|key=|redirect_https|enabled=");ls -l /etc/uhttpd.* /usr/sbin/uhttpd /lib/libustream* 2>/dev/null || true;netstat -ltn | grep -E ":(80|443|8443) " || true; logread | grep -Ei 'uhttpd.*(cert|TLS|key|https|error|disabled)' |tail -n 10'''
  log(g.do(cmd,'early.txt'))
  time.sleep(12)
  log(g.do(cmd,'later.txt'))
  log(g.do("uhttpd -? 2>&1|grep -E 'HTTPS|TLS|certificate|CGI|key file'; true",'usage.txt'))
  c.info['verified']=True
with ThreadPoolExecutor(2)as pool:list(pool.map(inspect,['im24','im25']))
