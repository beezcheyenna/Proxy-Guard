"""Retain first harness and adopt the same global VM cap as the other six cases."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,shutil,hashlib
plan=P('flows/plan.json'); data=json.loads(plan.read_text());r=data['cases'][0]
assert r['id']=='01r' and r['script']=='flows/observer-01r'
kit=P('flows/kit-01r')
shutil.copytree(P(r['script']),kit)
shutil.copy2('flows/kit-02/vmguard.py',kit/'vmguard.py')
r['script']=str(kit)
r['pinned']['vmguard.py']=hashlib.sha256((kit/'vmguard.py').read_bytes()).hexdigest()
shutil.copy2(plan,plan.parent/'original-plan.json')
plan.write_text(json.dumps(data,indent=1))
p=P('flows/read.py')
p.write_text(p.read_text().replace("data['result']=='in-progress'","data['result']!='executed'").replace("else:p=None","else:p=None\n if p is not None:p=P(c['script'])"))
