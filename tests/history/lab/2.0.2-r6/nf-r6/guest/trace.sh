[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
e=/mnt/pg-evidence
test -f /.proxy-guard-test-root && test -f /etc/pgvm-fixture
# In this disposable overlay only, trace init dispatch and capture the exit codes.
cat >/tmp/diagnose-stop.sh <<'END'
case "$1:$2" in
 /etc/init.d/proxy-guard:stop|/etc/init.d/proxy-guard-setup:stop)
  trace=/mnt/pg-evidence/init.trace
  printf 'init=%s action=%s pid=%s\n' "$1" "$2" "$$" >> "$trace"
  parent=$PPID
  for i in 1 2 3 4;do
   [ -f /proc/"$parent"/cmdline ] || break
   printf 'ancestor %s ' "$parent" >> "$trace"
   tr '\000' ' ' </proc/"$parent"/cmdline >>"$trace";echo >>"$trace"
   parent=$(awk '/^PPid:/{print $2}' /proc/"$parent"/status)
  done
  ubus() {
    local status
    command /bin/ubus "$@"
    status=$?
    printf 'ubus %s rc=%s\n' "$*" "$status" >>/mnt/pg-evidence/init.trace
    return "$status"
  }
  trap 'printf "init pid=%s rc=%s\n" "$$" "$?" >>/mnt/pg-evidence/init.trace' EXIT
  PS4='+stop> '
  set -x
 ;;
esac
END
{ head -1 "$e/rc.common";cat /tmp/diagnose-stop.sh;tail -n +2 "$e/rc.common"; } > /tmp/rc.diag
cat /tmp/rc.diag > /etc/rc.common
chmod 755 /etc/rc.common
cp /tmp/rc.diag "$e/rc.instrumented"

