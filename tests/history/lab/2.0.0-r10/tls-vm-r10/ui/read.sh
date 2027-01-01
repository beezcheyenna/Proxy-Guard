#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eo pipefail
python3 -B ui/read.py >ui/read.result
python3 -B ui/verify.py
python3 -B ui/results.py
python3 -B ui/timeline.py
python3 -B - <<'PY'
import json,collections,hashlib
from pathlib import Path as P
q=P.cwd()
r=json.loads(P('ui/index.json').read_text())
data=[]
for s in r:
 d=q/'runs'/s['case']; c=json.loads((d/'case.json').read_text()); g=d/c['fw']; b=d/'browser/evidence'
 sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
 pkg=next(k for k in c['kit'] if k.endswith(('.apk','.ipk')))
 expected=json.loads((q/'checks/r10.json').read_text())
 assert expected['items'][pkg]==sha(q/'candidate'/pkg)==c['kit'][pkg]
 assert sha(q/'candidate/SHA256SUMS')==expected['sha']
 assert 'luci-app-proxy-guard' not in (g/'evidence/packages-before').read_text()
 assert 'fresh' in (g/'base.txt').read_text()
 assert sha(q/'candidate'/pkg) in (g/'verify.txt').read_text()
 assert json.loads((g/'evidence/factory.json').read_text())['enabled']==False
 assert json.loads((g/'evidence/factory.json').read_text())['package_release']==10
 elf=(g/'native-check.txt').read_text().split()[0]
 assert elf==('4ce01540854f38f9ffb74668f7840feb313cef28cbea5097c9d31b2f2c807a84' if pkg.endswith('.ipk') else '14d4386cd7f93a2d102a8fd5378a0f8326bc8c92982a0be38275195f9c594d05')
 marks=[json.loads(x) for x in (b/'ui.jsonl').read_text().splitlines()]
 mismatch=[x['id'] for x in marks if x.get('result')=='review']
 errors=[x['id'] for x in marks if x['id'] in ('driver-error','at-error','js-error')]
 failures=[x.get('value') for x in marks if x['id']=='http']
 assert c['result']=='executed' and s['vm_exit']==[0,0]
 data.append(dict(id=s['id'],directory=s['case'],scenario=c['scenario'],fw=c['fw'],seconds=round(c['finished']-c['started'],1),candidate=pkg,hash=c['kit'][pkg],module=elf,build=s['build'],browser=s['browser'],matches=s['matched'],review=mismatch,errors=errors,http=failures,actions=s['clicks'],images=len(s['shots']),complete=s['values'].get('complete'),status=s['after']['ubus'],uci_match=s['uci_match']))
 print(s['id'],'matched',s['matched'],'unmatched',mismatch,'errors',errors,'http',failures)
P('ui/summary.json').write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
PY
python3 -B ui/toolbar.py >ui/toolbar.out
python3 -B ui/compare.py
