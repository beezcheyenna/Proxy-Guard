[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cp -a vm/rtrace vm/actual
cp -p "$R"/vm/synced/client/{bench,watch-time} vm/actual/client/
python3 - <<'PY'
from pathlib import Path as P
p=P('vm/actual/client/measure.py')
s=p.read_text().replace('delay=(109 if combo==\'pwxr\' else 234)+offset','delay=offset').replace('([600,320,600,180,600,410,600,0]*2)[rep]','[88,88,88,88,88,88][rep]').replace('  assert out.returncode==0\n  if scene','''  assert out.returncode==0
  check=json.loads(path.read_text())
  assert 0<check['replace_ns']<=check['renew_ns']<=check['kill_ns'] and check['kill_ns']-check['renew_ns']>=delay*1000000
  if scene''')
assert 'delay=offset' in s and "check['renew_ns']" in s and '[88,88' in s
compile(s,str(p),'exec');p.write_text(s)
PY
while ! test -f logs/busy-A.rc || ! test -f logs/busy-B.rc;do sleep 2; done
python3 -Bu jobs.py 'offset-A timer actual ow24 p2s tproxy 6 0 normal' 'offset-B timerb actual ow24 p2s tproxy 6 0 normal'
