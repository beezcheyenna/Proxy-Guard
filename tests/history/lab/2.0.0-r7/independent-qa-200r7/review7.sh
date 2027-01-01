[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -B verify7.py --final
python3 -B host7.py --save
python3 -B meter7.py
python3 -B matrix7.py
python3 -B track7.py
python3 -B bound7.py
python3 -B desk7.py
python3 -B api7r.py
python3 -B signal7.py
python3 -B peer7.py
python3 -B warmcheck7.py
python3 -B edge7.py
python3 -B sum7.py turns time verified assertions flagged machines board mobile cycles boots shots screens groups late

python3 -B adjudicate7.py
