[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
for p in "$INITIAL"/vm/runs/*;do
 e=$(echo "$p"/*/evidence)
 mode=$(basename "$p" |cut -d- -f5)
 for f in "$e"/*-json.json;do
  case "$f" in *-stop-json.json) continue ;;esac
  ucode readback.uc "$f" "$mode" | python3 -c 'import json,sys;x=json.load(sys.stdin); print(sys.argv[1],sys.argv[2],x["accepted"],x.get("result",""));sys.exit(not x["accepted"])' "$mode" "$(basename "$f")"
 done
done
