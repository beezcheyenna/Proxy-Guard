"""Verify the final offline test inventory before recording SHA-256 digests."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from catalog import *
from collections import Counter
from pathlib import Path
import os
def bundle():
 assert not any(p.is_dir()for p in P('staging').iterdir())
 report=obj(out/'html-validation.json')
 assert report['sha256']==digest(P('REPORT.zh-CN.html'))
 rec=obj(P('report-validation')/report['run']/'case.json')
 assert rec['result']=='executed'and rec.get('html_digest')==report['sha256']
 assert len(report['views'])==4
 for item in P('report-validation').glob('*/case.json'):
  d=obj(item)
  for q in d.values():
   if not isinstance(q,dict)or not q.get('command'):continue
   args=q['command']
   assert args[0].startswith('qemu-system-') and '-nodefaults'in args and q.get('exit')==0
   assert args[args.index('-nic')+1]=='none'
   links=[args[i+1]for i,t in enumerate(args)if t=='-netdev']
   assert len(links)==1 and links[0].startswith('stream,') and 'addr.type=unix' in links[0] and 'addr.path='+str(root/'staging/')+'/' in links[0]
 assert len((out/'passwall-switches.json').read_text())>0
 assert len(obj(out/'passwall-switches.json'))==2
 rows=obj(out/'runs.json')
 assert len(rows)==len(list(P('runs').glob('*/case.json')))
 print('x86 records',len(rows),Counter((r['outcome'],r['profile'])for r in rows))
 print('screenshots',sum(r['screen_count']for r in rows),'ARM records',len(obj(out/'arm.json')))
 print('network isolation',len((out/'isolation.csv').read_text().splitlines())-1)
 dest=out/'SHA256SUMS'
 rows=[]
 for f in sorted(P('.').rglob('*')):
  if f.parts[0] in ('staging','__pycache__') or f==dest:continue
  assert not f.is_symlink()
  if not f.is_file():continue
  assert f.resolve().is_relative_to(root)
  assert not any(c in str(f)for c in ['\n','\r','\\'])
  rows.append(digest(f)+'  '+str(f))
 dest.write_text('\n'.join(rows)+'\n')
 print('listed',len(rows),'files','manifest digest',digest(dest))
if __name__=='__main__':bundle()
