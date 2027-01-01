if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os
os.environ.update(PGLABVER='2.0.2-r23',CAP7='8',GROUP7='pw-only')
from runtime import *
with Case('ow24','pwxr',sys.argv[1]) as c:
 kit=c.tmp/'kit.raw';image(kit,16,Q/'stress'/sys.argv[1])
 media=ROOT/'projects/2.0.1-2.0.2/media'
 g=Machine(c,'ow24',base('ow24'),[kit,ROOT/'projects/proxy-guard-lab/feeds/deps-ow24.raw',media/'clients-ipk.raw',media/'peer.raw'])
 g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; cat /etc/openwrt_release; uname -r; test ! -e /etc/config/proxy_guard','base.txt')
 g.do('set -e; mkdir -p /mnt/qa /mnt/deps /mnt/clients /mnt/service /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount -o ro /dev/vdc /mnt/deps; mount -o ro /dev/vdd /mnt/clients; mount -o ro /dev/vde /mnt/service; mount /dev/vdf /mnt/out; cd /mnt/qa; sha256sum -c manifest','media.txt')
 print(g.do('sh /mnt/qa/init.sh >/mnt/out/init.log 2>&1; x=$?; tail -n 14 /mnt/out/init.log; cp /tmp/log/passwall.log /mnt/out/pw.log; exit $x','test.txt',650))
