[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export LC_ALL=C
python3 audit.py >audit.log
python3 measure.py >sizes.csv
for a in x86 armsr;do
 for v in full slim compact;do
 f="$a/$v/static/proxy_guard_native.so"
 readelf -h -l -d -W "$f" >"$a/$v/static/elf.log"
 grep 'GNU_STACK' "$a/$v/static/elf.log" | grep -q ' RW '
 grep -q 'ALL PASS' "$a-$v-local.log"
 grep -q 'ALL PASS' "$a-$v-missing.log"
 if [ "$v" != full ];then
 grep -q 'ALL PASS' "$a-$v-24.log"
 grep -q 'CA PASS' "$a-$v-ca.log"
 fi
 if [ "$v" = compact ];then
 grep -q 'ALL PASS' "$a-$v-probe-test.log"
 fi
 done
done
(cd dl && sha256sum -c openssl-3.5.10.tar.gz.sha256 && gpgv --status-fd 1 --keyring "$PWD/pub.gpg" curl-8.23.0.tar.xz.asc curl-8.23.0.tar.xz) >source-check.log 2>&1
(cd inputs && sha256sum -c --ignore-missing SHA256SUMS) >>source-check.log
{
 find base -name proxy_guard_native.so -type f
 find runtime runtime24 linklib headers -type f
 find x86 armsr -type f \( -name 'proxy_guard_native.so' -o -path '*/shared/*.so.*' -o -path '*/sys/usr/lib/lib*.a' -o -name 'probe' -o -name 'probe-static' \)
 printf '%s\n' inputs/*.apk inputs/*.gz dl/*.tar.xz dl/*.tar.gz *.sh *.py *.lua probe.c visible.map toolchain.txt runtime-versions.txt sizes.csv audit.log source-check.log notes.md
} |sort |xargs sha256sum >evidence.sha256
sha256sum -c --quiet evidence.sha256
date -u
