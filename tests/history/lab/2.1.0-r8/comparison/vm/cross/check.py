if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
os.environ.update(GROUP7='pgnice-check',CAP7='8')
with Case('ow24','none','inspect') as c:
 g=Machine(c,'ow24',base('ow24'),[]);g.boot()
 for i,cmd in enumerate([
 'test -z "$(ip -4 route show default)" && test -z "$(ip -6 route show default)" && cat /etc/openwrt_release; uname -r; ls -l /proc/self/{stack,wchan,syscall,schedstat}; cat /proc/self/stack; cat /proc/self/wchan; ls /sys/kernel; cat /proc/filesystems |grep -E "trace|debug"; cat /sys/kernel/notes | wc -c; true',
 'ls /proc/config.gz; which perf; which nft; which strace; which renice; head -2 /proc/kallsyms; grep -E " (nft_commit|nf_tables_commit|nfnetlink_rcv|nf_tables_valid_genid|synchronize_rcu|nf_tables_abort|nfnetlink_rcv_batch)([.[:space:]]|$)" /proc/kallsyms|head -22;ls /sys/kernel/btf|head; ls /lib/modules/$(uname -r)/ |grep -E "nlmon|trace|nf_tables|nfnetlink"; true',
 'mkdir -p /tmp/trc;mount -t tracefs tracefs /tmp/trc;ls /tmp/trc | head -40;cat /sys/kernel/debug/tracing/available_tracers;cat /tmp/trc/available_tracers;cat /proc/sys/kernel/perf_event_paranoid;cat /proc/sys/kernel/kptr_restrict;grep -E "CapEff|Seccomp" /proc/self/status;true',
 'test -e /proc/config.gz && zcat /proc/config.gz|grep -E "^CONFIG_(SCHED|KPROBE|FTRACE|DEBUG_FS|STACKTRACE|KALLSYMS|PERF_EVENTS|IKCONFIG|BPF|TRACE|NFNL|HZ)"; cat /proc/net/netlink|head; grep -E "nf_tables|nfnetlink" /proc/modules|head; true'
 ]):
  print(g.do(cmd,'inspect'+str(i)+'.txt'),flush=True)
