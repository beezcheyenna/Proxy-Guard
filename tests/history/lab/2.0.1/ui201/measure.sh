#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
python3 -B installs.py
python3 -B kit-verify.py
python3 -B analyze_ui.py >analysis/统计.log
python3 -B audit_fixed.py >analysis/核对.log
python3 -B words.py >analysis/文本候选.log
python3 -B supp.py >analysis/扩展核查.log
python3 -B validate201.py
python3 -B viewer.py
