#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
# Usage: bash flows/replay.sh 01r new-01r
# Replays an approved case in the same private Ubuntu lab, retaining original results.
set -eu
cd "$(dirname "$0")/.."
test "$PWD" = ${PG_LAB_ROOT}/projects/2.0.0-r8
umask 077
python3 -B - "$1" "$2" <<'PY'
import sys,json,os,pathlib,subprocess,re,hashlib,fcntl
P=pathlib.Path
src,new=sys.argv[1:]
assert re.fullmatch(r'[A-Za-z0-9_-]+',new)
out=P('logs')/('flows-'+new+'.log')
entry=next(x for x in json.loads(P('flows/index.json').read_text()) if x['id']=='flows-'+src)
case=json.loads((P('runs')/entry['case']/'case.json').read_text())
script=P(entry['kit'])
assert script.parent==P('flows') or script==P('scripts/flows')
for name,digest in {'runner.py':case['runner'],**{n:h for n,h in case['kit'].items()if n.startswith(('guest/','ui/'))}}.items():
 assert hashlib.sha256((script/name).read_bytes()).hexdigest()==digest,name
with P('logs/flows-exclusive.lock').open('a') as lock, out.open('x') as log:
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 assert not any(x.get('code','').startswith('flows-') and x.get('result')=='in-progress' for x in [json.loads(f.read_text())for f in P('runs').glob('*/case.json')])
 os.environ.update(CAP7='6' if src in ['01','01r'] else '8',GROUP7='flows-'+new)
 command=[sys.executable,'-Bu',str(script/'runner.py'),case['fw'],case['client'],case['scenario'],*case['args']]
 print(command)
 result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
sys.exit(result.returncode)
PY
