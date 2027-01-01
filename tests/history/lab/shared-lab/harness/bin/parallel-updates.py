if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,os
f=P('bin/case.py');s=f.read_text()
s=s.replace(" if test in ('fault_lifecycle','clock_fault','procd_budget','policy_generation','exit_fallback'):",""" if test in ('fault_lifecycle','clock_fault','procd_budget','policy_generation','policy_current','exit_fallback'):""")
s=s.replace(" args={'client_pair':",""" if test=='policy_current':
  step(g,'test','set -e; sed -e "59,74d" native_policy_generation.py >/tmp/pg-policy-current.py; cp /tmp/pg-policy-current.py /mnt/pg-evidence/; rc=0; /usr/libexec/proxy-guard maintenance || rc=$?; test "$rc" -eq 2; echo "PASS obsolete maintenance action absent, matching standard install"; python3 -B -u /tmp/pg-policy-current.py',550)
  return
 args={'client_pair':""")
s=s.replace(" if test=='schedule_traffic' and g.fw", """ if test=='fault_public':
  step(g,'scope','set -e; for item in sources4:10.77.0.2/32 sources6:fd77:88::2/128 local4:10.77.0.0/24 local6:fd77:88::/64; do k=proxy_guard.main.${item%%:*}; uci del "$k"; uci add_list "$k=${item#*:}"; done; uci commit proxy_guard; uci show proxy_guard')
  client_install(g,'pwx')
  step(g,'test','python3 -B -u native_fault_lifecycle.py /mnt/pg-evidence/fault',920)
  return
 if test=='schedule_traffic' and g.fw""")
f.write_text(s)
q=P(os.environ['out'])/'queue';f=q/'plan.json';plan=json.loads(f.read_text())
extra=[['ow24','policy_current','pwx','web'],['ow24','fault_public','pwx','public']]
assert not any(x in plan for x in extra)
f.with_suffix('.part').write_text(json.dumps(extra+plan,indent=2));f.with_suffix('.part').replace(f)
