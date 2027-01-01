[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
lane(){
 local fw=$1
 for s in narrow extra ui;do
  suite=pilot;if [ "$s" = ui ];then suite="wizard forms langs active timing dialogs";if [ "$fw" = is24 ];then suite="$suite save";fi;fi
  (cd "$s";bash run "$suite" "$fw" >"$fw.out" 2>&1)
  echo "$(date -u +%T) $s $fw $(grep -c ' executed$' "$s/$fw.out"||true)" >>logs/screens.out
 done
}
lane is24 & p=$!
lane ow24 & q=$!
wait "$p";wait "$q"
