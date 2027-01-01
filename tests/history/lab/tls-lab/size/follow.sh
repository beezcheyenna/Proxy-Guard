[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
for t in armsr-slim x86-full armsr-full;do
a=${t%-*};v=${t#*-}
for j in $(seq 1 300);do
 if [ -e "$a/$v/shared/libcrypto.so.3" ];then sleep 1;bash finish.sh "$a" "$v" && echo "PASS $t" || echo "FAILED $t";break;fi
 if grep -q -E 'ninja: build stopped|CMake Error at|^make: \*\*\*' "$t-curl.log" "$t-ssl.log" 2>/dev/null;then echo "build issue $t";break;fi
 sleep 4
done
done
