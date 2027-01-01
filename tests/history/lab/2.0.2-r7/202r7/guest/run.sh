[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -f /.proxy-guard-test-root
E=/mnt/pg-evidence
mode=$1
case "$mode" in
 guardblocked*|stoppedguard*) exec python3 -Bu blocked.py "$mode";;
 monitor*|guard*|live*|offlive*|stopped*) exec python3 -Bu live.py "$mode";;
esac
measure(){
 t=$1;shift
 rc=0
 "$@" >"$E/$t.stdout" 2>"$E/$t.stderr" || rc=$?
 echo "$t rc=$rc"
 cat "$E/$t.stdout" "$E/$t.stderr"
 echo "$rc" >"$E/$t.rc"
}
snap(){
 echo "--- $1 ---"
 sha256sum /etc/config/proxy_guard /etc/config/network /etc/config/dhcp /etc/config/firewall > "$E/$1.hashes"
 cat "$E/$1.hashes"
 ubus -S call service list '{"name":"proxy-guard"}' > "$E/$1.main"
 ubus -S call service list '{"name":"proxy-guard-setup"}' > "$E/$1.setup"
 cat "$E/$1.main" "$E/$1.setup"
 opkg status luci-app-proxy-guard | grep -E '^(Status|Version):'
 ubus -S call proxy_guard status > "$E/$1.rpc"
}
measure first opkg install r6/*.ipk
test "$(cat "$E/first.rc")" = 0
snap before
command -v cmp; command -v mktemp
ubus -S -t 3 call service list '{"name":"proxy-guard"}' > "$E/list.main"
ubus -t 3 call service list '{"name":"proxy-guard"}' > "$E/pretty"
tr -d '[:space:]' < "$E/pretty" > "$E/old-tr"
tr -d ' \t\r\n' < "$E/pretty" > "$E/new-tr"
cat /var/run/proxy-guard/control-generation >"$E/generation.before" 2>/dev/null || :
case "$mode" in
 error*) sh /mnt/pg-test/fault.sh "$mode"; export PATH=/tmp/pg-test-bin:$PATH;;
 setupoff*) /etc/init.d/proxy-guard-setup stop; sleep 2; snap setupoff;;
 registered*) /etc/init.d/proxy-guard start; sleep 2; snap registered;;
esac
if [ "$mode" = tty ];then
 rc=0
 strace -f -s 210 -e trace=process,write,writev -o /tmp/ttytrace opkg install r7/*.ipk >"$E/upgrade.stdout" 2>/dev/tty || rc=$?
 echo "$rc" > "$E/upgrade.rc"
 cat "$E/upgrade.stdout"
 grep -E 'execve\(.*(opkg|/etc/init.d/proxy-guard|/ubus|preinst|postinst|prerm|/cmp)|writev?\(2, .*([Nn]ot found|Command failed)|exited with' /tmp/ttytrace > "$E/calls.log"
elif [ "$mode" = syscall ];then
 measure upgrade strace -f -s 180 -e trace=process,write -o /tmp/calls opkg install r7/*.ipk
 grep -E 'execve\(.*(opkg|/etc/init.d/proxy-guard|/ubus|preinst|postinst|prerm)|write\(2, .*([Nn]ot found|Command failed)|wait4\(|exited with' /tmp/calls > "$E/calls.log"
else
 measure upgrade opkg install r7/*.ipk
fi
case "$mode" in
 error*) exec sh /mnt/pg-test/assertfault.sh "$mode";;
 tty) :;;
 *) test ! -s "$E/upgrade.stderr";;
esac
test "$(cat "$E/upgrade.rc")" = 0
test -s /var/run/proxy-guard/control-generation
cp /var/run/proxy-guard/control-generation "$E/generation.after"
test "$(cat "$E/generation.before")" != "$(cat "$E/generation.after")"
test -z "$(find /var/run/proxy-guard -name 'stop.*')"
snap after
cmp "$E/after.hashes" "$E/before.hashes" || { test "$(sha256sum "$E/after.hashes"|cut -d' ' -f1)" = "$(sha256sum "$E/before.hashes"|cut -d' ' -f1)"; }
test "$(/usr/libexec/proxy-guard-core check)" = 2.0.2
opkg status luci-app-proxy-guard | grep -Fx 'Version: 2.0.2-7'
/etc/init.d/proxy-guard-setup running
test ! -e /var/run/proxy-guard/removing
test ! -e /etc/proxy-guard/setup/pending.json
for s in S17proxy-guard-setup S18proxy-guard K09proxy-guard-setup K10proxy-guard;do test -x /etc/rc.d/"$s";done
echo 'PASS disabled upgrade, config, RPC, core, setup and links'

