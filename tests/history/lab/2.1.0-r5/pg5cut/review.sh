[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 original.py > proof/original.log
python3 aggregate.py > proof/aggregate.log
python3 diagnose.py > proof/details.log
python3 traceverify.py >proof/thread.log
python3 validate.py "$@" >proof/verification.log
cat proof/thread.log;grep -e 'kvm' -e 'vm Counter' -e 'step events' -e 'high-load' proof/verification.log
