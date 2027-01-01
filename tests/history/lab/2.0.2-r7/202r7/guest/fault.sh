[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -f /.proxy-guard-test-root
test -z "$(ip -4 route show default)" && test -z "$(ip -6 route show default)"
E=/mnt/pg-evidence
echo "$1" > /tmp/testcase
if [ "$1" = errorquery ];then
 mkdir -p /tmp/pg-test-bin
 cat > /tmp/pg-test-bin/ubus <<'UBUS'
#!/bin/sh
if [ "$*" = '-S -t 3 call service list {"name":"proxy-guard"}' ];then
    echo 'query via nonexistent socket' >>/mnt/pg-evidence/injected.txt
    exec /bin/ubus -s /tmp/pg-absent-test.sock "$@"
fi
exec /bin/ubus "$@"
UBUS
 chmod +x /tmp/pg-test-bin/ubus
 exit 0
fi
# Test only. Insert a fault in the disposable OS init dispatcher, never the IPK.
test "$(tail -n1 /etc/rc.common)" = '$action "$@"'
sed '$d' /etc/rc.common > /tmp/rc.inject
cat >>/tmp/rc.inject <<'END'
if [ "$initscript" = /etc/init.d/proxy-guard ] && [ "$action" = stop ];then
 echo "inject $(cat /tmp/testcase)" >>/mnt/pg-evidence/injected.txt
 case "$(cat /tmp/testcase)" in
  errormixed)
   cat /var/run/proxy-guard/missing-test-input >&2 || :
   ;;
  errorbus)
   ubus() {
    if [ "$1 $2 $3" = 'call service delete' ]; then
     /bin/ubus -s /tmp/pg-absent-test.sock "$@"
    else
     /bin/ubus "$@"
    fi
   }
   ;;
  errorstop)
   "$action" "$@"
   exit 75
   ;;
 esac
fi
$action "$@"
END
cat /tmp/rc.inject >/etc/rc.common
chmod 755 /etc/rc.common
cp /tmp/rc.inject "$E/rc.inject"

