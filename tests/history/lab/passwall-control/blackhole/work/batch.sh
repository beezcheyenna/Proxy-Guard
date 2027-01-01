[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for g in "$@";do
 test ! -e "stress/$g"
 cp -r stress/base "stress/$g"
 (cd "stress/$g";echo "$g" >group; sha256sum group *.ipk *.sh guest/* >manifest; python3 -B -c "import glob;[compile(open(p).read(),p,'exec') for p in glob.glob('guest/*.py')]")
 python3 -Bu work/stress.py "$g" >"logs/$g.txt" 2>&1 &
done
wait
tail -5 logs/"$1".txt
