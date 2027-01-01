#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
python3 -B 截图检查.py |tee 截图检查.log
python3 -B scripts/measure.py >checks/metrics.log
python3 -B scripts/checkbox.py >checks/checkbox.log
python3 -B scripts/checkviews.py >checks/layout.log
python3 -B scripts/dialogs.py |tee checks/dialogs.log
python3 -B 前后对照.py |tee checks/comparison.log
python3 -B scripts/gallery.py |tee checks/gallery.log
python3 -B scripts/cases.py --all |tee checks/cases.log
python3 -B scripts/review.py |tee checks/review.log
NODE_PATH="${NODE_PATH:?Specify the lab browser modules}" node scripts/verify.cjs |tee 图库检查.log
(cd ../output/playwright && shasum -a 256 -c ../../validation/checks/screenshots.sha256 >../../validation/checks/校验图片.log)
python3 -B - <<'PY'
import json
from pathlib import Path
f=json.loads(Path('checks/flags.json').read_text())
assert not f['issues'] and not f['warnings'],(len(f['issues']),len(f['warnings']))
print('PASS rendered UI, visibility, screenshots, menus, labels, buttons, dialogs and fields')
PY
