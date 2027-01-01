[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
python3 -B - <<'PY'
from pathlib import Path as P
exec(P('original/postflight.py').read_text().replace('report/base-readback.json','report/after-bases.json'))
PY
