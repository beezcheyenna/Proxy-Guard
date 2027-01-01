[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cp -a vm/mtrace vm/detail
cp "$PREV"/client/watch-time.c watch-original.c
export STAGING_DIR=$(echo "$W"/sdk-24-x86_64/staging_dir/target-*)
export PATH=$(echo "$W"/sdk-24-x86_64/staging_dir/toolchain-*/bin):$PATH
x86_64-openwrt-linux-musl-gcc -std=gnu17 -Wall -Wextra -Werror -O2 -o "$B/watch-time" watch-original.c
python3 - <<'PY'
from pathlib import Path as P
s=P('watch-original.c').read_text()
print(s[-556:])
s=s.replace('ns start, end, oncpu, waiting, times;', 'ns start, end, oncpu, waiting, times,state_at,call_before,call_at,loc_at;')
s=s.replace("q+=2;r->state=*q;","q+=2;r->state=*q;r->state_at=now();")
s=s.replace('if(get(d,"syscall"', 'r->call_before=now();if(get(d,"syscall"')
s=s.replace('if(!get(d,"wchan"', 'r->call_at=now();if(!get(d,"wchan"')
s=s.replace('    close(d);r->end=now();','    r->loc_at=now();close(d);r->end=now();')
s=s.replace('times call wchan','times call wchan state_at call_before call_at loc_at')
s=s.replace(r'%d %s\n",a->start',r'%d %s %lld %lld %lld %lld\n",a->start').replace('a->call,a->wchan);','a->call,a->wchan,a->state_at,a->call_before,a->call_at,a->loc_at);')
assert 'a->call_at' in s and 'r->loc_at=' in s and 'r->state_at=' in s
P('watch-detail.c').write_text(s)
PY
x86_64-openwrt-linux-musl-gcc -std=gnu17 -Wall -Wextra -Werror -O2 -o vm/detail/client/watch-time watch-detail.c
sha256sum "$B/watch-time" vm/mtrace/client/watch-time vm/detail/client/watch-time
while ! test -f logs/renew-A.rc || ! test -f logs/renew-B.rc;do sleep 2; done
python3 -Bu jobs.py 'detail-B timerb detail is24 pwxr ss 7 6 normal' 'detail-A timer detail is24 pwxr ss 7 6 normal'
