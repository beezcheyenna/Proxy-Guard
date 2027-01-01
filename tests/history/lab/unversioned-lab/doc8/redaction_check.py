if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
prev=P('../2.0.1')
from pathlib import Path as P
import json,re,sys,collections
assert P.cwd().name=='doc8'
group=sys.argv[1]
assert re.fullmatch('docshots-midnight',group) and group!='docshots-01'
sample=json.loads(P('docshots/'+group+'.json').read_text())
r=P(sample['run'])
a=prev/P(json.loads((prev/'docshots/docshots-01.json').read_text())['run'])
assert r.name.endswith('913b8505') or group!='docshots-02'
kit=P('staging')/r.name.split('-')[-1]
assert not kit.exists()
meta=json.loads((r/'case.json').read_text())
assert meta['result']=='executed' and meta['ephemeral_login'] and meta['code']==group
entry=P(sample['script'])
assert entry.resolve().parent==P('scripts').resolve() and entry.name.startswith('docshots')
code=(entry/'runner.py').read_text()
assert 'secrets.token_urlsafe(36)'in code and 'f.unlink(missing_ok=True)'in code
assert 'stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL' in (entry/'guest/init.sh').read_text()
assert 'readFileSync' in (entry/'ui/check.cjs').read_text()
roots=[entry,P('docshots'),P('logs/'+group+'.log'),r]
files=[p for root in roots for p in ([root] if root.is_file()else root.rglob('*')) if p.is_file()]
files=[p for p in files if p!=P('docshots/redaction_check.json')]
count=collections.Counter()
flagged=set()
checked=0
for p in files:
 if p.name=='lab-login' or p.suffix in ['.raw','.qcow2']:flagged.add(str(p))
 data=p.read_bytes()
 checked+=len(data)
 other=a/p.relative_to(r)if p.is_relative_to(r)else a
 baseline=other.read_bytes()if other.is_file()else b''
 for match in re.finditer(rb'[A-Za-z0-9_-]{48,}',data):
  v=match.group(0)
  if re.fullmatch(rb'[0-9a-f]{64}',v):count['hex64']+=1;continue
  if v in baseline:count['same_as_first']+=1;continue
  if r.name.encode()in v and len(v)<len(r.name)+48:count['run_name']+=1;continue
  flagged.add(str(p));count['other']+=1
result={'group':group,'staging_removed':True,'checked_files':len(files),'checked_bytes':checked,'token_pattern':'URL-safe ASCII token, 48 characters, check all spans >=48','counts':dict(count),'flagged_files':sorted(flagged),'roots':[str(x.relative_to(P.cwd()))if x.is_absolute() else str(x)for x in roots]}
print(json.dumps(result,ensure_ascii=False))
P('docshots/redaction_check.json').write_text(json.dumps(result,ensure_ascii=False,indent=1)+'\n')
assert not flagged

