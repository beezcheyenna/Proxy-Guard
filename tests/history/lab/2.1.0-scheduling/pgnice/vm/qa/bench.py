if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
os.environ.update(GROUP7='pgnice-close',CAP7='8')
jobs,iterations,seed=sys.argv[1:4]
assert jobs in ('0','6') and iterations.isnumeric() and seed.isnumeric()
with Case('ow24','none','close'+jobs+'-'+seed) as c:
 c.info.update(jobs=jobs,rounds=iterations,seed=seed)
 work=c.tmp/'kit';work.mkdir();shutil.copy2(Q.parent/'src/bench-close',work/'bench')
 kit=c.tmp/'kit.raw';image(kit,8,work)
 h=sha(work/'bench');c.info['meter']=h
 g=Machine(c,'ow24',base('ow24'),[kit]);g.boot()
 g.do('set -e;test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)";test ! -e /etc/config/proxy_guard;mkdir -p /mnt/qa /mnt/out;mount -o ro /dev/vdb /mnt/qa;mount /dev/vdc /mnt/out;cd /mnt/qa;echo "'+h+'  bench"|sha256sum -c -; cat /etc/openwrt_release;uname -r','base.txt')
 print(g.do('ls -l /proc/sysrq-trigger /sys/module/nf_tables/sections/.text /proc/thread-self/schedstat;test -f /proc/sys/kernel/perf_event_paranoid && cat /proc/sys/kernel/perf_event_paranoid; true','caps.txt'))
 out=g.do('ulimit -c 0; /mnt/qa/bench '+' '.join(sys.argv[1:4])+' >/mnt/out/log.txt 2>/mnt/out/err.txt;x=$?;cat /mnt/out/err.txt |tail -c 310;wc -l /mnt/out/log.txt; exit $x','result.txt',450);print(out)
 c.info['verified']=True

