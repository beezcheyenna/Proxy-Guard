[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
until grep -q ' paired-swap [0-9]' logs/queue.out;do sleep 8;done
# Once the paired boot guests have exited the second VM slot is free.
python3 -Bu scheduler.py 1
