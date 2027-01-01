[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -e
python3 -B life/audit.py >logs/life-audit.log
head -n3 logs/life-audit.log
python3 -B collect.py | cut -c1-120
python3 -B life/compare.py | tail -n1
python3 -B life/check_upgrades.py >logs/checked-uci.log
python3 -B life/control_summary.py
python3 -B - <<'PY'
from pathlib import Path as P
import json,csv,hashlib,re,collections
root=P('evidence')
rows=lambda path:list(csv.DictReader((root/path).open(),delimiter='\t'))
x=rows('life/确认流程.tsv')
assert len({r['场景']for r in x})==7
assert len(rows('life/iStoreOS升级复核.tsv'))==14
assert len(rows('life/TLS.tsv'))==114 and len(rows('life/同机对照.tsv'))==38
assert len(rows('life/升级.tsv'))==12 and all(r['文件字节相同']==r['UCI一致']=='True' for r in rows('life/升级.tsv'))
assert len(rows('life/summary.tsv'))==35 and sum(r['结果']=='通过' for r in rows('life/summary.tsv'))==30
assert all(r['结果相同']=='True'for r in rows('life/同机对照.tsv'))
assert len(rows('life/进程映射.tsv'))==12
q=[json.loads(p.read_text())for p in P('runs').glob('*/case.json')]
print('case results',collections.Counter(r['result'] for r in q),len(q))
assert all(r['result']!='in-progress'for r in q)
print('active disks',list(d for d in P('staging').iterdir()if d.is_dir()))
assert not list(d for d in P('staging').iterdir()if d.is_dir())
for p in root.rglob('*'):
 if not p.is_file():continue
 assert not p.is_symlink() and p.stat().st_size>0,p
 s=p.read_text()
 assert not re.search('cookie|password|token|sessionid|BEGIN (RSA|EC|OPENSSH|PRIVATE|ENCRYPTED)|passphrase|authorization:|ubus_rpc_session',s,re.I),p
 if p.suffix=='.md':
  assert '@RPC@'not in s and '@WHY@'not in s and '@PAIR@'not in s
  for f in re.findall(r'\]\(([^)]+)\)',s):
   assert f=='SHA256SUMS' or (p.parent/f).is_file(),(p,f)
 if p.suffix=='.json':json.loads(s)
assert (root/'虚拟机回归报告.md').is_file()
files=[p for p in sorted(root.rglob('*')) if p.is_file() and p!=root/'SHA256SUMS']
(root/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p.relative_to(root))+'\n'for p in files))
print('report files',len(files), 'valid')
PY
cd evidence
sha256sum -c --quiet SHA256SUMS
sha256sum SHA256SUMS 虚拟机回归报告.md
date -u
