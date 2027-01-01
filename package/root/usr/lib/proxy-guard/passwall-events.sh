#!/bin/sh
# Read stock set notifications. Only Proxy Guard's own nft table is writable.
set -eu
umask 077
run=/var/run/proxy-guard
owner=$1
request="$run/pw-watch-request"
ready="$run/pw-watch-ready"
[ -s "$request" ] || exit 1
{
    IFS= read -r epoch || exit 1
    IFS= read -r native || native=passwall
} <"$request"
# The policy can change between the supervisor's read and exec.
[ "$#" -lt 2 ] || [ "$epoch" = "$2" ] || exit 1
case "$native" in passwall) prefix=PSW ;; passwall2) prefix=PSW2 ;; *) exit 1 ;; esac
# Legacy PassWall owns the one-line marker; PassWall2 owns its two-line marker.
matches() {
    local got next extra
    [ -s "$1" ] || return 1
    {
        IFS= read -r got && [ "$got" = "$epoch" ] || return 1
        if IFS= read -r next; then
            [ "$native" = passwall2 ] && [ "$next" = "$native" ] || return 1
        else
            [ "$native" = passwall ] && [ -z "$next" ] || return 1
        fi
        ! IFS= read -r extra && [ -z "$extra" ]
    } <"$1"
}
same_request() { matches "$request"; }
marker() {
    printf '%s\n' "$epoch"
    [ "$native" = passwall ] || printf '%s\n' "$native"
}
same_request || exit 1
dir=$(mktemp -d "$run/pw-events.XXXXXX") || exit 1
child=
reader=
own_socket=
# A fresh subscription cannot vouch for notifications missed by its predecessor.
invalidate() {
    same_request && [ ! -e "$run/stopped" ] && [ ! -e "$run/removing" ] || return 0
    IFS= read -r token </proc/sys/kernel/random/uuid || return 1
    printf '%s%s' "${2:-}" "$token" >"$dir/change" && mv "$dir/change" "$run/${1:-pw-set-change}"
}
cleanup() {
    if [ -n "$own_socket" ] && matches "$ready" &&
        [ -s "$run/pw-watch-socket.json" ] && IFS= read -r active_socket <"$run/pw-watch-socket.json" &&
        [ "$active_socket" = "$own_socket" ]; then
        rm -f "$ready" "$run/pw-watch-socket.json"
        invalidate || :
    fi
    if [ -n "$child" ]; then kill "$child" 2>/dev/null || :; wait "$child" 2>/dev/null || :; fi
    if [ -n "${reader:-}" ]; then kill "$reader" 2>/dev/null || :; wait "$reader" 2>/dev/null || :; fi
    rm -f "$dir/stream" "$dir/batches" "$dir/change" "$dir/ready" "$dir/socket" "$dir/unverified"
    rmdir "$dir" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 0' HUP INT TERM
mkfifo "$dir/stream" "$dir/batches"
exec 7<>"$dir/stream" 8<>"$dir/batches"
lua /usr/lib/proxy-guard/passwall-batch.lua "$native" <&7 >&8 &
reader=$!
/usr/libexec/proxy-guard-core "watch-$native" >"$dir/stream" 7>&- 8>&- &
child=$!
same_request && kill -0 "$child" 2>/dev/null || exit 1
# A live pid can still be before exec() or before netlink subscription.
if ! ucode /usr/lib/proxy-guard/passwall-monitor-ready.uc "$child" "$epoch" "$native" >"$dir/socket"; then
    if same_request && [ ! -e "$run/stopped" ] && [ ! -e "$run/removing" ]; then
        if ! matches "$run/pw-watch-unverified"; then
            marker >"$dir/unverified" && mv "$dir/unverified" "$run/pw-watch-unverified"
            logger -t proxy-guard -p daemon.warning 'PassWall nft event subscription could not be verified' || :
        fi
    fi
    exit 1
fi
IFS= read -r own_socket <"$dir/socket" && [ -n "$own_socket" ] || exit 1
same_request && kill -0 "$child" 2>/dev/null || exit 1
mv "$dir/socket" "$run/pw-watch-socket.json"
rm -f "$run/pw-watch-unverified"
invalidate
marker >"$dir/ready"
same_request || exit 1
mv "$dir/ready" "$ready"
# A busy full audit can hold the private writer while a native set changes.
# Keep the first proven generation and the union of changed names until the
# incremental writer succeeds or requires a fresh full policy.
sync_elements() {
    if [ -n "$dirty" ]; then
        if [ -z "$retrying" ]; then previous=$(cat "$run/pw-set-change" 2>/dev/null || :); fi
        # Mark a membership-only transaction separately. A new subscription
        # or a changed set definition must invalidate the path immediately.
        if [ -n "$element_prefix" ] && [ -n "$previous" ]; then
            invalidate pw-set-change "elements:${previous##*:}:"
        else
            invalidate
        fi
        dirty=
        retry_at=0
        retry_delay=1
    fi
    [ "$tick" -ge "$retry_at" ] || return 0
    if ucode /usr/lib/proxy-guard/passwall-path-sync.uc elements "$pending" "$previous" >/dev/null 2>&1; then
        :
    else
        local rc=$?
        if [ "$rc" -eq 75 ]; then
            retrying=1
            retry_at=$((tick + retry_delay))
            [ "$retry_delay" -ge 5 ] || retry_delay=$((retry_delay + 1))
            return 0
        fi
    fi
    pending=
    retrying=
    element_prefix=elements:
}
pending=
dirty=
element_prefix=elements:
retrying=
previous=
retry_at=0
retry_delay=1
scope_pending=
scope_sent=
last=
while kill -0 "$owner" 2>/dev/null && kill -0 "$child" 2>/dev/null && kill -0 "$reader" 2>/dev/null &&
    same_request && [ ! -e "$run/stopped" ] && [ ! -e "$run/removing" ]; do
    matches "$ready" || break
    if IFS= read -r -t 1 line <&8; then
        case "$line" in
            batch) scope_sent=; continue ;;
            'flush ruleset'|'add table inet proxy_guard_path'|'delete table inet proxy_guard_path'|'flush table inet proxy_guard_path')
                scope_pending=1 ;;
            *' inet proxy_guard_path '*)
                # Ignore changes made by our own split/element reconciler.
                # Only the permanent scope or a new base hook needs a check.
                rest=${line#* }; kind=${rest%% *}
                rest=${rest#* inet proxy_guard_path }; object=${rest%% *}
                case "$kind" in
                    rule|chain)
                        case "$object" in
                            forward|gate4|gate6) scope_pending=1 ;;
                            *) case "$kind:$line" in chain:*' hook '*) scope_pending=1 ;; esac ;;
                        esac ;;
                    set|element)
                        case "$object" in sources4|sources6|local4|local6) scope_pending=1 ;; esac ;;
                esac
                ;;
            "add table inet $native"|"delete table inet $native"|"flush table inet $native")
                scope_pending=1 ;;
            *" inet $native "*)
                rest=${line#* }; kind=${rest%% *}
                rest=${rest#* inet "$native" }; object=${rest%% *}
                case "$kind" in
                    rule|chain)
                        case "$object" in
                            PSW_SINK_*)
                                # The jump can survive a reload while its target becomes a drop.
                                if [ "$native" = passwall ]; then scope_pending=1; fi ;;
                            dstnat|"${prefix}_DNS"|"${prefix}_NAT"|mangle_prerouting|"${prefix}_RULE"|"${prefix}_MANGLE"|"${prefix}_MANGLE_V6")
                                scope_pending=1 ;;
                        esac
                        ;;
                    set|element)
                        case "$object" in ''|*[!a-zA-Z0-9_]*) continue ;; esac
                        [ "$kind" != set ] || element_prefix=
                        case " $pending " in *" $object "*) ;; *) pending="$pending $object" ;; esac
                        dirty=1
                        ;;
                esac
                ;;
        esac
    fi
    # Rules, hooks and scope changes invalidate the old proof immediately.
    # Only membership updates use the one-second writer throttle below.
    if [ -n "$scope_pending" ]; then
        if [ -z "$scope_sent" ]; then
            invalidate pw-scope-change
            scope_sent=1
        fi
        scope_pending=
    fi
    [ -n "$pending" ] || continue
    read -r up other </proc/uptime
    tick=${up%.*}
    [ "$last" != "$tick" ] || continue
    last=$tick
    # No incremental baseline exists during the first bulk import.
    if [ ! -s "$run/pw-decision.json" ]; then
        invalidate
        pending= dirty= retrying=
        element_prefix=elements:
        continue
    fi
    sync_elements
done
