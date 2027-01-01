[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
while ! test -s logs/launch8.rc || ! test -s logs/follow8.rc || ! test -s net/logs/delayed-re2-8.rc;do sleep 6;done
for p in logs/{suite,launch8,matched,matched2,extras,cpu7,follow7,follow8,panels-when-ready,loadagain}.rc net/logs/delayed-re2-8.rc;do test "$(cat "$p")" = 0 || { echo "check $p";exit 1; };done
bash validate8.sh >logs/validate8.log 2>&1
bash archive8.sh >logs/archive8.log 2>&1
