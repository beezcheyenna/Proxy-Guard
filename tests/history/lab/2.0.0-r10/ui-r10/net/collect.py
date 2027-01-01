"""Keep selected evidence in the private handover. Original logs stay in runs/."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,pathlib,shutil,hashlib,sys
from pathlib import Path as P
Q=P.cwd()
assert Q.name=='2.0.0-r10'
net=Q/'net'
data=json.loads((net/'analysis.json').read_text())
evidence=net/'evidence'
evidence.mkdir(exist_ok=True)
for case,row in data.items():
 if row['status']=='in-progress':continue
 base=Q/row['path'];dst=evidence/case
 dst.mkdir(exist_ok=True)
 def preserve(f):
  dest=dst/f.relative_to(base)
  if not f.is_file():return
  dest.parent.mkdir(exist_ok=True,parents=True)
  if dest.exists():assert dest.read_bytes()==f.read_bytes(),f
  else:shutil.copy2(f,dest)
 for name in ['case.json','runner-error.txt']:preserve(base/name)
 for machine in [row['platform'],'peer']:
  if not (base/machine).is_dir():continue
  for name in ['base.txt','verify.txt','resources.txt','initial-status.json','steps.jsonl','bootid.txt','bootid-next.txt','reboot-mount.txt','result.txt','init.txt']:preserve(base/machine/name)
  d=base/machine/'evidence'
  for name in ['checks.jsonl','arrivals.jsonl','samples.jsonl','milestones.jsonl','http-begin.jsonl','https-begin.jsonl','sent.jsonl','keep.jsonl','setup.jsonl','wait.jsonl','factory.json','last-guard.uci','transitions.jsonl','packages-before','packages-after','run.log','observe-err.jsonl','snapshots.jsonl','udp-check.jsonl','product-events.jsonl']:preserve(d/name)
 if case in ('net-C','net-C2'):
  d=base/row['platform']/'evidence'
  for name in ['kernel.jsonl','file-events.jsonl','nft-event.jsonl']:
   preserve(d/name)
 if case in ('net-D','net-D2','net-E','net-H'):
  d=base/row['platform']/'evidence'
  for name in ['kernel.jsonl','file-events.jsonl','nft-event.jsonl','events.jsonl','path-audit.jsonl','ping.jsonl','client-stable.nft','reloaded-stable.nft','monitor-control.nft','off-control.nft']:
   preserve(d/name)
 hashes=''
 for f in sorted(base.rglob('*')):
  if f.is_file():hashes+=hashlib.file_digest(f.open('rb'),'sha256').hexdigest()+'  '+str(f.relative_to(Q))+'\n'
 (dst/'all-files.sha256').write_text(hashes)
print(len(list(evidence.rglob('*'))),'paths',sum(p.stat().st_size for p in evidence.rglob('*')if p.is_file()),'bytes')
