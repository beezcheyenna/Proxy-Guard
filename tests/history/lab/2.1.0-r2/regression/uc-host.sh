[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
src=$1
out="$PWD/scan/$src"
dir="$out/host"
mkdir -p "$dir"
echo "export function cursor() { die('UCI only runs in the isolated guest'); };" > "$dir/uci.uc"
cp "$src"/package/root/usr/lib/proxy-guard/{passwall-log.uc,fast-state.uc} "$dir/"
cp "$src"/tests/{passwall_log_corpus.json,fast_state_test.uc,heartbeat_fast_test.uc,passwall_log_test.uc,passwall_log_languages.uc} "$dir/"
for x in "$dir"/{fast_state_test,heartbeat_fast_test,passwall_log_test,passwall_log_languages}.uc "$src"/tests/{client_adapters_test,passwall_runtime_profile_test}.uc;do
 ucode -L "$dir" -c -o /dev/null "$x"
 case "$x" in *fast_state_test.uc|*heartbeat_fast_test.uc) :;; *) continue;; esac
 path=$(realpath "$x"); (cd "$src"; ucode -L "$dir" "$path")
done
ucode -L "$dir" -c -o /dev/null "$src/package/root/usr/lib/proxy-guard/inspect-client.uc"
echo 'PASS host compile with UCI import stub; actual UCI required in guest'
