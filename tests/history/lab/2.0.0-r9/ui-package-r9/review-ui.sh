#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
python3 -B analyze_ui.py >analysis/统计.log
python3 -B audit_fixed.py >analysis/核对.log
python3 -B validate.py
python3 -B - <<'PY'
import csv,collections,json
from pathlib import Path as P
data=json.loads(P('analysis/matrix-summary.json').read_text())
for fw,m in data.items():
 d=m['metrics'];print(fw,'pages',d['frames'],'buttons',d['buttons'],'toolbar',d['offTools'],'notice',m['notice'],'checks',dict(collections.Counter(m['checks'])))
for n in ['UI实测矩阵','按钮测量','键盘与保存','原生缩放']:
 r=list(csv.DictReader(open('analysis/'+n+'.csv',encoding='utf-8-sig')))
 print(n,len(r),sum(int(a.get('仅边缘未命中',0))for a in r))
PY
python3 -B viewer.py
