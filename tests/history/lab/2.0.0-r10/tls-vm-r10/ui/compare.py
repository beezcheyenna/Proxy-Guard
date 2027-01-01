if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from pathlib import Path as P
import collections,json,re,hashlib,csv
base=P((_lab_root + '/projects/2.0.0-r10'))
def rows(f):return [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def assess(d):
 b=d/'browser/evidence'
 marks=rows(b/'ui.jsonl'); got=collections.Counter((e['id'],json.dumps(e['expected'],sort_keys=True)) for e in marks if 'expected'in e)
 failed=[e['id'] for e in marks if e.get('result')=='review']
 issues=[e for e in marks if e['id'] in ('http','js-error','at-error','driver-error')]
 prelogin=[e for e in issues if e.get('detail')=='/cgi-bin/luci/' and ((e['id']=='http' and e.get('value')==403) or(e['id']=='js-error' and 'uci/get' in str(e.get('value')) and 'Access denied' in str(e.get('value'))))]
 unexpected=[e['id'] for e in issues if e not in prelogin]
 logs=b/'observe-error.log'
 lines=logs.read_text().splitlines() if logs.exists() else []
 mismatched=[line[:18] for line in lines if line and not ('response.json' in line or 'Response body is not available' in line or 'response.body' in line or 'network' in line.lower() or 'at ' in line or 'Protocol error' in line or 'identifier' in line or 'Error:' in line)]
 return dict(matches=sum(e.get('result')=='match'for e in marks),failed=failed,login403=sum(e['id']=='http' for e in prelogin),loginrpc=sum(e['id']=='js-error' for e in prelogin),other=unexpected,observer_lines=len(lines),observer_exceptions=sum('Error:' in line for line in lines),observer_extra=mismatched),got
index=json.loads(P('ui/summary.json').read_text())
results=[]
for entry in index:
 cid=entry['id'].split('-')[2]
 d=P('runs')/entry['directory']
 m=json.loads((d/'case.json').read_text())
 ref=[p.parent for p in (base/'runs').glob('*-ui-*/case.json') if json.loads(p.read_text()).get('code')=='flows-'+cid]
 current,got=assess(d)
 record=dict(id=entry['id'],current=current)
 if ref:
  ref,=ref
  prior,expected=assess(ref)
  record.update(prior=prior,reference=ref.name,extra=[t[0] for t in (got-expected).elements()],missing=[t[0] for t in (expected-got).elements()])
  reference=json.loads((ref/'case.json').read_text())
  assert m['scenario']==reference['scenario'] and m['args']==reference['args'] and m['fw']==reference['fw'] and m['client']==reference['client']
  for k,h in m['kit'].items():
   if k.startswith(('ui/','guest/')): assert h==reference['kit'][k],k
 results.append(record)
 print(record)
P('ui/baseline.json').write_text(json.dumps(results,indent=2,ensure_ascii=False)+'\n')
