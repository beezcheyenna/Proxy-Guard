[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
mkdir -p scratch
cp -p "$R"/scratch/isolated-signal.{py,sh} scratch/
sed '/^bash scratch/,$d' "$R"/run-native >scratch/run-native
python3 - <<'PY'
from pathlib import Path as P
f=P('src/tests/native_lease_test.c');s=f.read_text()
assert s.count('assert(early_stat(buf,id,PW_MANAGER)==0);')==1
s=s.replace('assert(early_stat(buf,id,PW_MANAGER)==0);', '''assert(early_stat(buf,id,PW_MANAGER)==1);
    assert(early_stat(buf,id,0)==0 && early_stat(buf,id,PW_TUN)==0);
    assert(early_stat(buf,(struct pw_id){123,56},PW_MANAGER)<0);
    assert(early_stat(buf,(struct pw_id){124,55},PW_MANAGER)<0);''')
s=s.replace('        assert(early_stat(buf,id,PW_CORE)==0);','        assert(early_stat(buf,id,PW_CORE)==0);\n        assert(early_stat(buf,id,PW_MANAGER)==0);')
f.write_text(s)
f=P('scratch/isolated-signal.py')
s=f.read_text()
s=s[:s.index('    if(role==PW_MANAGER){')]+s[s.index('    wait_clear();'):]
s=s.replace('lease_grant(p,true,42)','lease_grant(p,role==PW_CORE,42)').replace('manager exclusion and original exit x8','manager withdrawal x8')
f.write_text(s)
PY
bash scratch/isolated-signal.sh
bash scratch/run-native
