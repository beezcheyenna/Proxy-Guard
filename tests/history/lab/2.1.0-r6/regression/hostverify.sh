[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while ! test -s logs/build.rc; do sleep 6;done
test "$(cat logs/build.rc)" = 0
for n in ack-test:ack supervisor:supervision;do cp logs/${n%:*}.log logs/${n#*:}.log;done
python3 -Bu scripts/ipk.py >logs/contents.log
python3 -Bu focus/ipk-diff.py >logs/compare-ipk.log
python3 -Bu scratch/idcheck.py >logs/identity.log
lua5.1 scratch/checklan.lua >logs/checklan.log
bash scratch/channel-test.sh >logs/channel.log
