if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import hashlib,json,shutil
d=P((_lab_root + '/projects/2.0.0-r8'))
u=P('scripts/upgrade')
shutil.copytree('scripts/grid',u)
f=u/'runner.py'
s=f.read_text()
needle="  self.info['kit']="
s=s.replace(needle,"""  old=Q.parent/'2.0.0-r8'/'candidate'
  assert sha(old/'SHA256SUMS')=='3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52'
  before=next(old.glob('luci-app-proxy-guard*x86_64.'+typ))
  assert sha(before)+'  '+before.name in (old/'SHA256SUMS').read_text().splitlines()
  assert sha(old/'proxy-guard-local.pem')==sha(CAND/'proxy-guard-local.pem')
  (work/'prior').mkdir()
  shutil.copy2(before,work/'prior'/before.name)
"""+needle)
assert "work/'prior'"in s
f.write_text(s)
f=u/'guest/init.sh'
s=f.read_text()
off=s.index('cd /mnt/qa\nif [ "$mgr" = apk ];then')
s=s[:off]+"""cd /mnt/qa
if [ "$mgr" = apk ];then
 cp proxy-guard-local.pem /etc/apk/keys/
 chmod 644 /etc/apk/keys/proxy-guard-local.pem
 apk --no-network --repositories-file /dev/null add /mnt/qa/prior/*.apk
else
 opkg install /mnt/qa/prior/*.ipk
fi
inventory > /mnt/out/packages-r8
grep -E '^luci-app-proxy-guard( - |-)(2[.]0[.]0-r?8)([[:space:]]|$)' /mnt/out/packages-r8
test "$(uci get proxy_guard.main.enabled)" = 0
test "$(uci get proxy_guard.main.socks_port)" = 1070
( cd /www/luci-static/resources; sha256sum view/proxy-guard/*.js proxy_guard*.js ) >/mnt/out/ui-r8
uci set proxy_guard.main.socks_port=11171
uci commit proxy_guard
uci export proxy_guard > /mnt/out/modified-r8.uci
sha256sum /etc/config/proxy_guard >/mnt/out/before-r9.sha256
"""+s[off:]
s+="""\nuci export proxy_guard > /mnt/out/after-r9.uci
sha256sum /etc/config/proxy_guard >/mnt/out/after-r9.sha256
test "$(uci get proxy_guard.main.socks_port)" = 11171
test "$(uci get proxy_guard.main.enabled)" = 0
test "$(uci get proxy_guard.main.check_mode)" = public
test "$(cat /mnt/out/modified-r8.uci)" = "$(cat /mnt/out/after-r9.uci)"
echo 'upgrade retained custom port and entire exported config'
"""
f.write_text(s)

