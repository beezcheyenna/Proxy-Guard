[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
for base in "$INITIAL"/vm/runs "$PWD"/pw27/runs;do
 for p in "$base"/*;do
  e=$(echo "$p"/*/evidence)
  if ! test -e "$e/on-restart-json.json"; then continue;fi
  mode=$(basename "$p"|cut -d- -f5)
  for f in "$e"/{on-restart,switch-on,on-fw4,pre-enabled,on-start,sink-restore}-json.json;do
   if test -e "$f";then ucode compare-actions.uc "$mode" "$e/switch-off-json.json" "$f";fi
  done
 done
done
