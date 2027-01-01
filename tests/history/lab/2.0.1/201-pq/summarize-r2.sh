[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
for j in $(seq 1 190); do
  if grep -Eq 'compile error|QA failed' logs/build.log;then tail -20 logs/build.log;exit 1;fi
  if [[ $(grep -c 'QA OK' logs/build.log || true) == 10 ]] && grep -q 'ALL_SIGNED_QA' logs/prepare.log && ! compgen -G 'tmp/test-keys-*' >/dev/null; then break;fi
  sleep 2
done
python3 -B audit.py | tee logs/audit.log
python3 -B validate201.py | tee logs/payload.log
python3 -B check-handshakes.py
