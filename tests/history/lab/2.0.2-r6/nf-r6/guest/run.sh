[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -f /.proxy-guard-test-root
E=/mnt/pg-evidence
mode=$1
case "$mode" in
 guardcheck*) exec python3 -Bu recheck.py "$mode";;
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
measure first opkg install r5/*.ipk
test "$(cat "$E/first.rc")" = 0
snap before
case "$mode" in
 diagnostic*|pair*) sh /mnt/pg-test/trace.sh "$mode";;
 setupoff*) /etc/init.d/proxy-guard-setup stop; sleep 2; snap setupoff;;
 registered*) /etc/init.d/proxy-guard start; sleep 2; snap registered;;
esac
if [ "$mode" = tty ];then
 test -t 0
 rc=0
 strace -f -s 220 -e trace=process,write,writev -o /tmp/ttytrace opkg install r6/*.ipk >"$E/upgrade.stdout" 2>/dev/tty || rc=$?
 echo "$rc" > "$E/upgrade.rc"
 cat "$E/upgrade.stdout"
 grep -E 'execve\(.*(opkg|/etc/init.d/proxy-guard|/ubus|preinst|postinst|prerm)|writev?\(2, .*([Nn]ot found|Command failed)|wait4\(|exited with' /tmp/ttytrace > "$E/calls.log"
 grep -E 'writev?\(2, .*([Nn]ot found|Command failed)' "$E/calls.log" > "$E/ttywrite.txt" || :
elif [ "$mode" = syscall ];then
 measure upgrade strace -f -s 180 -e trace=process,write -o /tmp/calls opkg install r6/*.ipk
 grep -E 'execve\(.*(opkg|/etc/init.d/proxy-guard|/ubus|preinst|postinst|prerm)|write\(2, .*([Nn]ot found|Command failed)|wait4\(|exited with' /tmp/calls > "$E/calls.log"
else
 measure upgrade opkg install r6/*.ipk
fi
test "$(cat "$E/upgrade.rc")" = 0
snap after
cmp "$E/after.hashes" "$E/before.hashes" || { test "$(sha256sum "$E/after.hashes"|cut -d' ' -f1)" = "$(sha256sum "$E/before.hashes"|cut -d' ' -f1)"; }
test "$(/usr/libexec/proxy-guard-core check)" = 2.0.2
opkg status luci-app-proxy-guard | grep -Fx 'Version: 2.0.2-6'
/etc/init.d/proxy-guard-setup running
test ! -e /var/run/proxy-guard/removing
test ! -e /etc/proxy-guard/setup/pending.json
for s in S17proxy-guard-setup S18proxy-guard K09proxy-guard-setup K10proxy-guard;do test -x /etc/rc.d/"$s";done
echo 'PASS disabled upgrade, config, RPC, core, setup and links'
if [ "$mode" = plain ] || [ "$mode" = baseline ];then
 measure stop1 /etc/init.d/proxy-guard stop
 measure delete ubus call service delete '{"name":"proxy-guard"}'
 measure setupstop /etc/init.d/proxy-guard-setup stop
 measure stop2 /etc/init.d/proxy-guard-setup stop
 measure setupstart /etc/init.d/proxy-guard-setup start
fi
