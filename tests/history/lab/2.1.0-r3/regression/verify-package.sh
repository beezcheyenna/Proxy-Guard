[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
umask 077
w=$(cat logs/work)
(cd src;sha256sum --quiet -c ../logs/source.sha256)
cmp logs/source.sha256 logs/server.sha256
(cd candidate;sha256sum -c SHA256SUMS)
python3 -B isolation.py --final
python3 -B boundary.py --final
python3 -B recovery.py --final
python3 -B verify-cases.py --final
python3 -B latency.py --final
python3 -B thread-check.py --final
python3 -B details.py --final
python3 -B scheduled.py
python3 -B collect27.py
python3 -B check-first.py
python3 -B verifyui.py
python3 -B scratch/idcheck.py
lua5.1 scratch/checklan.lua
bash peer.sh
bash build.sh ipk >logs/final-ipk.log 2>&1 || { tail -n7 logs/final-ipk.log;exit 1; }
cmp ipk/*.ipk out/24-x86_64/*.ipk
cmp ipk/*.ipk "$w"/out/24-x86_64/*.ipk
cmp ipk/*.ipk candidate/*.ipk
(cd ipk;sha256sum -c SHA256SUMS)
python3 -B scripts/ipk.py
echo 'CHECKS AND PACKAGING COMPLETE'
