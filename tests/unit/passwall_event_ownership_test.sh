#!/bin/sh
# Run the production marker and finalizer functions against private test files.
set -eu
src=$(dirname "$0")/../../package/root/usr/lib/proxy-guard/passwall-events.sh
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
run="$root/state"
mkdir "$run"
request="$run/pw-watch-request"
ready="$run/pw-watch-ready"
epoch=00000000-0000-4000-8000-000000000042
sed -n '/^matches() {/,/^same_request || exit 1/{/^same_request || exit 1/d;p;}' "$src" > "$root/functions"
sed -n '/^invalidate() {/,/^trap cleanup EXIT/{/^trap cleanup EXIT/d;p;}' "$src" >> "$root/functions"
# Supply the UUID input in the scratch tree, including on non-Linux hosts.
printf '%s\n' "$epoch" > "$root/uuid"
sed 's@/proc/sys/kernel/random/uuid@"$root/uuid"@g' "$root/functions" > "$root/local"
. "$root/local"
child=
reader=
checks=0
yes() { "$@" || exit 1; checks=$((checks+1)); }
no() { if "$@"; then exit 1; fi; checks=$((checks+1)); }
native=passwall
marker > "$request"; yes same_request
native=passwall2
no same_request
marker > "$request"; yes same_request
native=passwall
no same_request
native=passwall2
printf '%s\npasswall2\ntrailing\n' "$epoch" > "$request"; no same_request
printf '%s\npasswall2\n\n' "$epoch" > "$request"; no same_request
printf '%s\npasswall2\ntrailing' "$epoch" > "$request"; no same_request
printf '%s\npasswall2' "$epoch" > "$request"; no same_request
marker > "$request"; marker > "$ready"
printf 'new socket\n' > "$run/pw-watch-socket.json"
own_socket='old socket'
dir=$(mktemp -d "$run/worker.XXXXXX")
cleanup
yes test -f "$ready"; yes test -f "$run/pw-watch-socket.json"; no test -e "$run/pw-set-change"
native=passwall
own_socket='new socket'
dir=$(mktemp -d "$run/worker.XXXXXX")
cleanup
yes test -f "$ready"; yes test -f "$run/pw-watch-socket.json"; no test -e "$run/pw-set-change"
native=passwall2
dir=$(mktemp -d "$run/worker.XXXXXX")
cleanup
no test -e "$ready"; no test -e "$run/pw-watch-socket.json"; yes test -s "$run/pw-set-change"
# Exercise the production queue against a deterministic, busy local writer.
sed -n '/^sync_elements() {/,/^}/p' "$src" > "$root/sync"
. "$root/sync"
attempts=0
invalidate() { printf '%schanged-%s' "${2:-}" "$tick" >"$run/pw-set-change"; }
ucode() {
    attempts=$((attempts+1))
    printf '%s|%s|%s\n' "$2" "$3" "$4" >"$root/invocation"
    return "$writer_code"
}
printf 'initial' >"$run/pw-set-change"
tick=10; retry_at=0; retry_delay=1; retrying=; dirty=1; pending=' set4'; previous=; element_prefix=elements:
writer_code=75; sync_elements
yes test "$pending" = ' set4'; yes test "$previous" = initial; yes test "$retrying" = 1
yes test "$(cat "$run/pw-set-change")" = elements:initial:changed-10
tick=11; pending=' set4 set6'; dirty=1; sync_elements
yes test "$(cat "$root/invocation")" = 'elements| set4 set6|initial'
yes test "$(cat "$run/pw-set-change")" = elements:initial:changed-11
tick=12; sync_elements; yes test "$attempts" -eq 3
sync_elements; yes test "$attempts" -eq 3
tick=14; writer_code=0; sync_elements
yes test "$attempts" -eq 4; yes test -z "$pending"; yes test -z "$retrying"
tick=15; dirty=1; pending=' set6'; writer_code=3; sync_elements
yes test "$(cat "$root/invocation")" = 'elements| set6|elements:initial:changed-11'
yes test -z "$pending"; yes test -z "$retrying"
yes test "$(cat "$run/pw-set-change")" = elements:changed-11:changed-15
# A set definition in a busy batch cannot be demoted by a later element.
tick=16; dirty=1; pending=' set6'; element_prefix=; writer_code=75; sync_elements
yes test "$(cat "$run/pw-set-change")" = changed-16
tick=17; dirty=1; writer_code=0; sync_elements
yes test "$(cat "$run/pw-set-change")" = changed-17
tick=18; dirty=1; pending=' set4'; sync_elements
yes test "$(cat "$run/pw-set-change")" = elements:changed-17:changed-18
printf 'PASS %s native watcher ownership, retry and handoff checks\n' "$checks"
